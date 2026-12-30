package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fix19 收紧判定后的回归测试（7 处误报源）。
//
// 背景：2026-12-28 对香港生产存量 610 条 logic findings 做无害重放复核，
// 抽样 16 条高危里 13 条是误报。根因只有两条：
//   - 检测器只看 HTTP 状态码，不验证响应体是否真的包含所声称的敏感内容；
//   - 普遍缺少「不带凭据 / 不带 payload」的基线对照。
//
// 这里每一处都成对验证：真漏洞仍检出 + 原误报场景不再报。

func newGateClient() (*DeepClient, LogicOptions) {
	opts := LogicOptions{Timeout: 5 * time.Second}.normalized()
	return NewDeepClient(opts.Timeout), opts
}

// honeypotEcho 复刻生产上的 qiji.wang:6888 —— 对任意路径都把完整请求 URL 回显。
func honeypotEcho(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "Yep, I totally found the page: http://%s%s", r.Host, r.URL.RequestURI())
}

// ---- 1. backup_file_exposure ----

// 登录超时 JSON：200 + 非 HTML + 长度够，修正前会被判成「数据库备份泄露全部业务数据」。
func TestBackupFileIgnoresAuthTimeoutJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code":"401","msg":"登录访问超时！"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeBackupFile(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("登录超时 JSON 不应判备份暴露，实际=%+v", fs)
	}
}

// 蜜罐回显请求 URL：修正前同样被判 critical。
func TestBackupFileIgnoresHoneypotEcho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(honeypotEcho))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeBackupFile(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("蜜罐回显不应判备份暴露，实际=%+v", fs)
	}
}

// 「给定关键字不在字典中」这类框架错误信封，修正前也被判 critical。
func TestBackupFileIgnoresFrameworkErrorEnvelope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"State":-1,"Message":"给定关键字不在字典中。"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeBackupFile(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("框架错误信封不应判备份暴露，实际=%+v", fs)
	}
}

// 真的 SQL dump：建表 + 插入语句同时出现，必须仍然检出。
func TestBackupFileDetectsRealSQLDump(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write([]byte("-- MySQL dump 10.13\nCREATE TABLE `users` (\n  `id` int NOT NULL\n);\nINSERT INTO `users` VALUES (1,'admin');\n"))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	fs := ProbeBackupFile(context.Background(), c, srv.URL, opts)
	if len(fs) == 0 {
		t.Fatal("真实 SQL dump 应检出备份暴露")
	}
	if fs[0].Severity != "critical" {
		t.Fatalf("SQL dump 应为 critical，实际=%s", fs[0].Severity)
	}
}

// 真的压缩包：认魔数，不认 Content-Type。
func TestBackupFileDetectsZipMagic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain") // 故意给错 Content-Type
		w.Write([]byte("PK\x03\x04rest-of-zip-bytes-padding-padding"))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeBackupFile(context.Background(), c, srv.URL, opts); len(fs) == 0 {
		t.Fatal("zip 魔数应检出备份压缩包暴露")
	}
}

// ---- 2. ssrf ----

// 蜜罐把注入的 169.254.169.254 回显回来，修正前被判 critical。
func TestSSRFIgnoresEchoedPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(honeypotEcho))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeSSRF(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("回显注入载荷不应判 SSRF，实际=%+v", fs)
	}
}

// 服务端真的取回了云元数据字段，必须仍然检出。
func TestSSRFDetectsRealMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ami-id":"ami-0abc123","instance-id":"i-0123456789","local-ipv4":"10.0.0.5"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	fs := ProbeSSRF(context.Background(), c, srv.URL, opts)
	if len(fs) == 0 {
		t.Fatal("真实云元数据回显应检出 SSRF")
	}
	if fs[0].Severity != "critical" {
		t.Fatalf("云元数据 SSRF 应为 critical，实际=%s", fs[0].Severity)
	}
}

// ---- 3. jwt_vulnerability ----

// 公开端点：带 alg:none token 与不带 token 返回完全相同的数据。
// 修正前只看「200 + 有 user 字段」就判 critical。
func TestJWTIgnoresPublicEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"username":"admin","phone":"13800138000","role":"admin"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeJWT(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("公开端点不应判 JWT 绕过，实际=%+v", fs)
	}
}

// 端点无凭据时 401、携带 alg:none 时返回身份数据 —— 这才是真的绕过。
func TestJWTDetectsAlgNoneBypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			w.Write([]byte(`{"code":401,"msg":"未登录"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"username":"admin","phone":"13800138000","role":"admin"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	fs := ProbeJWT(context.Background(), c, srv.URL, opts)
	if len(fs) == 0 {
		t.Fatal("基线被拒 + 伪造 JWT 拿数据，应检出 JWT 绕过")
	}
	if fs[0].Severity != "critical" {
		t.Fatalf("JWT 绕过应为 critical，实际=%s", fs[0].Severity)
	}
}

// ---- 4. race_condition ----

// 默认关闭：绝不能向目标发任何请求（原来的实现会真的 POST 扣减）。
func TestRaceConditionDisabledByDefault(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(401)
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeRaceCondition(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("默认应关闭竞态探测，实际=%+v", fs)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("默认关闭时不应发任何请求，实际发出 %d 个", n)
	}
}

// 开启但端点本来就公开（无凭据也 200）：并发成功证明不了任何东西。
func TestRaceConditionIgnoresPublicEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"balance":100,"orderId":"ORD-1"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	opts.AllowStatefulProbes = true
	opts.HighPrivCookie = "sid=abc"
	if fs := ProbeRaceCondition(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("公开端点不应判竞态，实际=%+v", fs)
	}
}

// 开启 + 基线被拒 + 5 个并发都成功 + 状态标识各不相同：仍应检出。
func TestRaceConditionDetectsConcurrentStateChange(t *testing.T) {
	var mu sync.Mutex
	seq := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") == "" && r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			w.Write([]byte(`{"code":401,"msg":"未登录"}`))
			return
		}
		mu.Lock()
		seq++
		n := seq
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"success":true,"balance":%d,"orderId":"ORD-%d"}`, 100-n, n)
	}))
	defer srv.Close()

	c, opts := newGateClient()
	opts.AllowStatefulProbes = true
	opts.HighPrivCookie = "sid=abc"
	fs := ProbeRaceCondition(context.Background(), c, srv.URL, opts)
	if len(fs) == 0 {
		t.Fatal("基线被拒 + 并发各自落账，应检出竞态")
	}
	if fs[0].Severity != "high" {
		t.Fatalf("竞态为间接证据，severity 应为 high 而非 critical，实际=%s", fs[0].Severity)
	}
}

// 开启但没有会话：无法区分「鉴权通过」与「本来就公开」，不应发包。
func TestRaceConditionSkipsWithoutSession(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(401)
	}))
	defer srv.Close()

	c, opts := newGateClient()
	opts.AllowStatefulProbes = true // 开了但没有会话
	if fs := ProbeRaceCondition(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("无会话不应判竞态，实际=%+v", fs)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("无会话时不应发任何请求，实际发出 %d 个", n)
	}
}

// ---- 5. password_reset ----

// 找回密码页面本来就该公开，「页面可达」不是漏洞。
func TestPwdResetIgnoresPublicResetPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><h1>找回密码</h1><form><input name="account"></form></body></html>`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbePwdReset(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("公开的找回密码页不应报漏洞，实际=%+v", fs)
	}
}

// 匿名响应里直接下发了可用的重置令牌 —— 这才是真问题。
func TestPwdResetDetectsTokenLeak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"msg":"找回密码","resetToken":"a1b2c3d4e5f6g7h8"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	fs := ProbePwdReset(context.Background(), c, srv.URL, opts)
	if len(fs) == 0 {
		t.Fatal("重置令牌泄露应检出")
	}
	if fs[0].Severity != "critical" {
		t.Fatalf("令牌泄露应为 critical，实际=%s", fs[0].Severity)
	}
}

// ---- 6. looksLikeData / logicHasDataField ----

func TestLogicHasDataFieldRequiresNonEmptyValue(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"空 username 不算数据", `{"username":""}`, false},
		{"null token 不算数据", `{"token":null}`, false},
		{"零金额不算数据", `{"amount":0}`, false},
		{"占位值不算数据", `{"name":"null"}`, false},
		{"真实 username 算数据", `{"username":"admin"}`, true},
		{"真实手机号算数据", `{"phone":"13800138000"}`, true},
		{"非零金额算数据", `{"amount":12.5}`, true},
		{"非空对象算数据", `{"data":[{"id":1}]}`, true},
		{"数据表格算数据", `<table><tr><td>x</td></tr></table>`, true},
	}
	for _, tc := range cases {
		if got := logicHasDataField(tc.body); got != tc.want {
			t.Errorf("%s: logicHasDataField(%q) = %v, want %v", tc.name, tc.body, got, tc.want)
		}
	}
}

// 生产上真实的误报形态：响应体只有 {"username":""}，被判成「读到用户数据」。
func TestUnauthorizedIgnoresEmptyUsername(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"username":""}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	ep := LogicEndpoint{URL: srv.URL + "/api/user/info", Method: "GET"}
	if f, ok := probeUnauthorized(context.Background(), c, ep, "GET", DeepResponse{StatusCode: 200}, opts); ok {
		t.Fatalf("空 username 不应判未授权访问，实际=%+v", f)
	}
}

// ---- 7. phpinfo 敏感文件签名 ----

// 错误页/蜜罐把请求路径回显出来，路径里含 phpinfo —— 裸 `phpinfo` 签名会命中。
func TestSensitiveFileIgnoresEchoedPhpinfoPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(honeypotEcho))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeSensitiveFiles(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("回显的 phpinfo 路径不应判探针暴露，实际=%+v", fs)
	}
}

// 真的 phpinfo 输出（PHP Version x.y）必须仍然检出。
func TestSensitiveFileDetectsRealPHPInfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.1.2</h1><table><tr><td>System</td><td>Linux</td></tr></table></body></html>`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeSensitiveFiles(context.Background(), c, srv.URL, opts); len(fs) == 0 {
		t.Fatal("真实 phpinfo 输出应检出")
	}
}

// 生产上遇到的形态：仅 25 字节 `<?php phpinfo(); ?>` 源码未被解析直接返回，
// 没有泄露任何 PHP 版本/配置项/环境变量，按「无实际危害」口径不应报探针暴露。
func TestSensitiveFileIgnoresUnparsedPHPSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(`<?php phpinfo();?>`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeSensitiveFiles(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("未解析的 phpinfo 源码无环境信息，不应检出，实际=%+v", fs)
	}
}

// 生产上真实的误报形态：/config.json 返回不带 <script> 的「Site Under Constructions」
// 占位页，被 isFrontendHTML 漏过，又靠 <meta name="viewport"> 命中裸词 `port`。
func TestBackupFileIgnoresScriptlessPlaceholderPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">` +
			`<title>Site Under Constructions</title>` +
			`<meta name="format-detection" content="telephone=no">` +
			`<meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=no"/>` +
			`</head><body><div class="body"><h1>Site Under Constructions.</h1></div></body></html>`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeBackupFile(context.Background(), c, srv.URL, opts); len(fs) != 0 {
		t.Fatalf("占位页不应判配置文件暴露，实际=%+v", fs)
	}
}

// 真的配置文件：键值赋值形式，必须仍然检出。
func TestBackupFileDetectsRealConfigFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"datasource":{"url":"jdbc:mysql://10.0.0.9:3306/app"},"password":"s3cr3t","username":"root"}`))
	}))
	defer srv.Close()

	c, opts := newGateClient()
	if fs := ProbeBackupFile(context.Background(), c, srv.URL, opts); len(fs) == 0 {
		t.Fatal("真实配置文件应检出")
	}
}

// ---- 公共闸门自检 ----

func TestBodyEchoesRequestURL(t *testing.T) {
	if !bodyEchoesRequestURL("Yep, I totally found the page: http://h/backup.zip", "http://h/backup.zip") {
		t.Error("模板文案 + 回显 URL 应识别为蜜罐")
	}
	if bodyEchoesRequestURL(`{"code":401,"msg":"登录访问超时！"}`, "http://h/backup.zip") {
		t.Error("不含请求 URL 的响应不应判为回显")
	}
	// 内容很长的正常页面即使提到 URL 也不该判为回显
	long := "x"
	for i := 0; i < 9000; i++ {
		long += "y"
	}
	if bodyEchoesRequestURL(long+"http://h/a", "http://h/a") {
		t.Error("长响应不应判为回显")
	}
}

func TestStripEchoedRequest(t *testing.T) {
	const payload = "http://169.254.169.254/latest/meta-data/"
	body := "proxy said: " + payload + " (echoed)"
	got := stripEchoedRequest(body, "http://h/api/fetch?url="+payload, payload)
	if strings.Contains(got, "169.254.169.254") {
		t.Fatalf("回显载荷未被剥离：%q", got)
	}
	if reCloudMetaEvidence.MatchString(got) {
		t.Fatalf("剥离后不应再命中元数据证据：%q", got)
	}
}
