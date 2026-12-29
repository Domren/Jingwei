package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestLogicProbeDetectsUnauthorized 验证未授权访问判定：无凭据拿到受保护数据 → 命中。
func TestLogicProbeDetectsUnauthorized(t *testing.T) {
	t.Skip("越权类探测器已按要求停用：判定需高低权会话基线，批量任务不提供该参数，原理上无法成立（生产核验 52 条全部不成立）")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/info":
			// 不带凭据也返回受保护数据
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"id":1,"username":"admin","email":"a@b.com","phone":"13800000000"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/api/user/info", Method: "GET"},
	}, LogicOptions{Timeout: 5 * time.Second, MaxEndpoints: 10})

	found := false
	for _, f := range fs {
		if f.Kind == LogicUnauthorized {
			found = true
		}
	}
	if !found {
		t.Fatalf("应判定未授权访问，实际 findings=%+v", fs)
	}
}

// TestLogicProbeNoFalsePositiveOnLogin 验证登录页/401 不误判为未授权。
func TestLogicProbeNoFalsePositiveOnLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"unauthorized","msg":"请先登录"}`))
	}))
	defer srv.Close()

	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/api/secret", Method: "GET"},
	}, LogicOptions{Timeout: 5 * time.Second})
	for _, f := range fs {
		if f.Kind == LogicUnauthorized {
			t.Fatalf("401 登录拒绝不应判未授权访问：%+v", f)
		}
	}
}

// TestLogicProbeSkipsDangerousEndpoints 验证 delete/remove 等写端点被内置拦截，一个包都不发。
func TestLogicProbeSkipsDangerousEndpoints(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Write([]byte(`{"id":1,"username":"x"}`))
	}))
	defer srv.Close()

	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/api/user/delete", Method: "GET"},
		{URL: srv.URL + "/api/removeAll", Method: "POST"},
		{URL: srv.URL + "/api/data/drop", Method: "GET"},
	}, LogicOptions{Timeout: 5 * time.Second})
	if hit {
		t.Fatal("写端点不应发出任何请求")
	}
	if len(fs) != 0 {
		t.Fatalf("写端点不应产出发现：%+v", fs)
	}
}

// TestLogicProbeIDOR 验证水平越权：改 id 拿到不同数据。
func TestLogicProbeIDOR(t *testing.T) {
	t.Skip("越权类探测器已按要求停用：判定需高低权会话基线，批量任务不提供该参数，原理上无法成立（生产核验 52 条全部不成立）")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/order" {
			id := r.URL.Query().Get("id")
			w.Header().Set("Content-Type", "application/json")
			if id == "1" {
				w.Write([]byte(`{"id":1,"username":"alice","amount":100}`))
			} else {
				w.Write([]byte(`{"id":2,"username":"bob","amount":999}`))
			}
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/api/order?id=1", Method: "GET", Cookie: "sess=abc", Params: []string{"id"}},
	}, LogicOptions{Timeout: 5 * time.Second})
	found := false
	for _, f := range fs {
		if f.Kind == LogicIDOR {
			found = true
		}
	}
	if !found {
		t.Fatalf("应判定水平越权，实际=%+v", fs)
	}
}

// TestLogicProbeUploadHarmlessOnly 验证未授权上传只发无害 .txt，且命中。
func TestLogicProbeUploadHarmlessOnly(t *testing.T) {
	var gotFilename, gotContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/upload" && r.Method == "POST" {
			r.ParseMultipartForm(1 << 20)
			if f, hdr, err := r.FormFile("file"); err == nil {
				gotFilename = hdr.Filename
				gotContentType = hdr.Header.Get("Content-Type")
				f.Close()
			}
			w.WriteHeader(200)
			w.Write([]byte(`{"success":true,"url":"/files/jw-logic.txt"}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/upload", Method: "POST"},
	}, LogicOptions{Timeout: 5 * time.Second, AllowUpload: true})
	found := false
	for _, f := range fs {
		if f.Kind == LogicUpload {
			found = true
		}
	}
	if !found {
		t.Fatalf("应判定未授权上传，实际=%+v", fs)
	}
	if !strings.HasSuffix(gotFilename, ".txt") {
		t.Fatalf("上传文件必须是 .txt 无害标记，实际=%s", gotFilename)
	}
	if gotContentType != "text/plain" {
		t.Fatalf("上传内容类型必须 text/plain，实际=%s", gotContentType)
	}
}

// TestLogicSafeMethod 验证写方法被拒绝。
func TestLogicSafeMethod(t *testing.T) {
	for _, m := range []string{"DELETE", "PUT", "PATCH"} {
		if logicSafeMethod(m) {
			t.Fatalf("%s 不应被允许", m)
		}
	}
	for _, m := range []string{"GET", "HEAD", "OPTIONS", "POST"} {
		if !logicSafeMethod(m) {
			t.Fatalf("%s 应被允许", m)
		}
	}
}

// TestLogicProbeNoFalsePositiveOnHTMLPage 前端 HTML 首页（JS 描述含「用户信息」）不应误判未授权。
func TestLogicProbeNoFalsePositiveOnHTMLPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<!DOCTYPE html><html><body><h1>电商系统</h1><script>
		  const endpoints=[{path:"/user/info",desc:"用户信息"},{path:"/order/list",desc:"订单列表"}];
		</script></body></html>`))
	}))
	defer srv.Close()
	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/mall/", Method: "GET"},
	}, LogicOptions{Timeout: 5 * time.Second})
	for _, f := range fs {
		if f.Kind == LogicUnauthorized {
			t.Fatalf("前端 HTML 首页不应判未授权访问：%+v", f)
		}
	}
}

// TestLogicProbeNoFalsePositiveOnLoginEndpoint 登录接口（公开、返回 username）不应误判未授权。
func TestLogicProbeNoFalsePositiveOnLoginEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"id":1,"username":"alice","role":"user"}`))
	}))
	defer srv.Close()
	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/login", Method: "GET"},
	}, LogicOptions{Timeout: 5 * time.Second})
	for _, f := range fs {
		if f.Kind == LogicUnauthorized {
			t.Fatalf("登录接口不应判未授权访问：%+v", f)
		}
	}
}

// TestLogicProbeBrokenAuth 认证端点无凭据即签发会话 → 判未授权令牌获取。
func TestLogicProbeBrokenAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 不校验密码，直接发会话（任意用户登录）
		http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "sess-admin"})
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"id":3,"username":"admin","role":"admin","token":"eyJhbGciOiJIUzI1NiJ9.abc"}`))
	}))
	defer srv.Close()
	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/login", Method: "GET"},
	}, LogicOptions{Timeout: 5 * time.Second})
	found := false
	for _, f := range fs {
		if f.Kind == LogicBrokenAuth {
			found = true
		}
	}
	if !found {
		t.Fatalf("应判定未授权令牌获取，实际=%+v", fs)
	}
}

// TestLogicProbeNormalLoginNotBroken 正常登录（需密码、无凭据拒绝）不应误判未授权令牌。
func TestLogicProbeNormalLoginNotBroken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"invalid credentials","msg":"密码错误"}`))
	}))
	defer srv.Close()
	fs := LogicProbe(context.Background(), []LogicEndpoint{
		{URL: srv.URL + "/login", Method: "POST"},
	}, LogicOptions{Timeout: 5 * time.Second})
	for _, f := range fs {
		if f.Kind == LogicBrokenAuth {
			t.Fatalf("正常登录不应判未授权令牌：%+v", f)
		}
	}
}
