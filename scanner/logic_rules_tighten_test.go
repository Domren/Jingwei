package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 收紧判定后的回归测试。
//
// 每一类都成对验证：
//   - 「真漏洞」仍能检出（收紧不能把真问题一起过滤掉）；
//   - 「原先误报的场景」不再报（这才是收紧的目的）。
//
// 背景：生产上 610 条 logic findings 里，session_fixation 125 /
// missing_security_headers 77 / open_redirect 16 / object_storage 10 条
// 大部分是判定过宽导致的误报——例如把「返回 200 且没有 Set-Cookie 的静态页」
// 当成会话固定，把「Location 是同站相对路径」当成开放重定向。

// ---- session_fixation ----

// 静态页既不下发会话也不理 URL 参数，不构成会话固定。
// 修正前这条会被报出来（原判定只看「200 且 Set-Cookie 无 session 字样」）。
func TestSessionFixationIgnoresStaticPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><h1>Welcome to nginx!</h1></body></html>`))
	}))
	defer srv.Close()

	fs := ProbeSessionFixation(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(fs) != 0 {
		t.Fatalf("静态页不应判会话固定，实际=%+v", fs)
	}
}

// 服务端把 URL 里指定的会话 ID 采纳进 Set-Cookie —— 这才是会话固定。
func TestSessionFixationDetectsAdoptedSessionID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid := r.URL.Query().Get("sid")
		if sid != "" {
			// 服务端直接信任外部传入的会话 ID 并下发为 Cookie
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: sid, Path: "/"})
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	fs := ProbeSessionFixation(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	found := false
	for _, f := range fs {
		if f.Kind == LogicSessionFix {
			found = true
		}
	}
	if !found {
		t.Fatalf("服务端采纳注入的会话 ID 应判会话固定，实际=%+v", fs)
	}
}

// ---- open_redirect ----

// Location 指向真正的外部主机才算开放重定向。
func TestOpenRedirectDetectsExternalLocation(t *testing.T) {
	cases := []struct {
		name string
		loc  string
	}{
		{"绝对 URL", "https://evil-attacker.example/phish"},
		{"协议相对 URL", "//evil-attacker.example/phish"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", tc.loc)
				w.WriteHeader(http.StatusFound)
			}))
			defer srv.Close()

			fs := ProbeOpenRedirect(context.Background(), NewDeepClient(5*time.Second),
				srv.URL, LogicOptions{Timeout: 5 * time.Second})
			found := false
			for _, f := range fs {
				if f.Kind == LogicOpenRedirect {
					found = true
				}
			}
			if !found {
				t.Fatalf("Location=%q 应判开放重定向，实际=%+v", tc.loc, fs)
			}
		})
	}
}

// Location 是同站相对路径（payload 被拼进路径）不构成开放重定向——
// 生产样本：/api/redirecthttps:/evil-attacker.example。
func TestOpenRedirectIgnoresSameSiteRelativeLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// payload 被原样拼进路径，重定向目标仍在本站
		w.Header().Set("Location", r.URL.Path+r.URL.RawQuery)
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	fs := ProbeOpenRedirect(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	for _, f := range fs {
		if f.Kind == LogicOpenRedirect {
			t.Fatalf("同站相对路径不应判开放重定向：%+v", f)
		}
	}
}

// locationPointsToHost 的边界：相对路径里出现目标域名也不认。
func TestLocationPointsToHostRejectsRelativePath(t *testing.T) {
	negative := []string{
		"/api/redirecthttps:/evil-attacker.example",
		"/redirect?url=https://evil-attacker.example",
		"evil-attacker.example",
		"",
	}
	for _, loc := range negative {
		if locationPointsToHost(loc, "evil-attacker.example") {
			t.Fatalf("相对路径 %q 不应判为指向外部主机", loc)
		}
	}
	positive := []string{
		"https://evil-attacker.example/x",
		"http://evil-attacker.example",
		"//evil-attacker.example/x",
	}
	for _, loc := range positive {
		if !locationPointsToHost(loc, "evil-attacker.example") {
			t.Fatalf("外部主机 %q 应判为指向 evil-attacker.example", loc)
		}
	}
}

// ---- object_storage ----

// 真正的 S3 ListBucket 响应应判对象存储匿名可列举。
func TestObjectStorageDetectsListBucketXML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>corp-attachments</Name>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>contracts/2026/q1.pdf</Key><Size>184320</Size></Contents>
  <Contents><Key>contracts/2026/q2.pdf</Key><Size>201728</Size></Contents>
</ListBucketResult>`))
	}))
	defer srv.Close()

	fs := ProbeObjectStorage(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	found := false
	for _, f := range fs {
		if f.Kind == LogicObjectStorage {
			found = true
		}
	}
	if !found {
		t.Fatalf("ListBucketResult 响应应判对象存储匿名可列举，实际=%+v", fs)
	}
}

// 普通 JSON 页面含 "Name" / "Key" 字段不构成对象存储——
// 生产上「往普通站点根路径拼 ?delimiter=/&max-keys=100」就是这么误报的。
func TestObjectStorageIgnoresPlainJSONPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code":0,"data":{"Name":"首页","Key":"banner-01","Prefix":"home","list":[{"id":1}]}}`))
	}))
	defer srv.Close()

	fs := ProbeObjectStorage(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	for _, f := range fs {
		if f.Kind == LogicObjectStorage {
			t.Fatalf("普通 JSON 页面不应判对象存储：%+v", f)
		}
	}
}

func TestLooksLikeListBucketXMLRequiresProtocolRoot(t *testing.T) {
	if looksLikeListBucketXML(`{"Name":"x","Key":"y","Contents":[]}`) {
		t.Fatal("无 ListBucketResult 根元素的 JSON 不应判为 ListBucket 响应")
	}
	if looksLikeListBucketXML(`<html><body><Key>foo</Key></body></html>`) {
		t.Fatal("HTML 页面里的 <Key> 不应判为 ListBucket 响应")
	}
	if !looksLikeListBucketXML(`<ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>`) {
		t.Fatal("标准 ListBucketResult 应被识别")
	}
	if !looksLikeListBucketXML(`<s3:ListAllMyBucketsResult><s3:Buckets><s3:Bucket/></s3:Buckets></s3:ListAllMyBucketsResult>`) {
		t.Fatal("带命名空间的 ListAllMyBucketsResult 应被识别")
	}
}

// ---- missing_security_headers ----

// 已有 X-Frame-Options 即视为有点击劫持防护，不报。
func TestSecHeadersIgnoresSiteWithXFO(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	fs := ProbeSecHeaders(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(fs) != 0 {
		t.Fatalf("有 X-Frame-Options 不应报缺失安全头，实际=%+v", fs)
	}
}

// CSP frame-ancestors 与 X-Frame-Options 等效，同样不报。
func TestSecHeadersIgnoresSiteWithFrameAncestors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	fs := ProbeSecHeaders(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(fs) != 0 {
		t.Fatalf("有 CSP frame-ancestors 不应报缺失安全头，实际=%+v", fs)
	}
}

// 两者皆无 → 页面确实可被第三方 iframe 嵌入，报且降级为 low。
func TestSecHeadersReportsClickjackingAsLow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	fs := ProbeSecHeaders(context.Background(), NewDeepClient(5*time.Second),
		srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(fs) != 1 {
		t.Fatalf("无任何 frame 防护应报 1 条，实际=%+v", fs)
	}
	if fs[0].Kind != LogicSecHeaders {
		t.Fatalf("Kind 应为 %s，实际=%s", LogicSecHeaders, fs[0].Kind)
	}
	if fs[0].Severity != "low" {
		t.Fatalf("配置类问题 severity 应为 low，实际=%s", fs[0].Severity)
	}
	if !strings.Contains(fs[0].Detail, "frame-ancestors") {
		t.Fatalf("Detail 应说明 frame-ancestors 缺失，实际=%s", fs[0].Detail)
	}
}
