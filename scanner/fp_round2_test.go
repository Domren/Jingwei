package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 第二轮 500 资产检测（sx-web500-r2）41 条发现中 29 条误报的回归用例。
// 每个用例对应一类线上误报：通用错误页、登录页匿名 Cookie、公开门户页、
// 静态文档 POST、base64 里的 AKIA、13 字节假 zip、文档示例连接串、301 自跳转。

//  1. 通用错误页（运行异常/系统发生错误）对任意路径返回 200，不得再判成
//     Actuator/Druid 暴露或运行日志泄露。
func TestFP2_GenericErrorPage_NoActuatorNoLog(t *testing.T) {
	errPage := `<!DOCTYPE html><html><head><title>运行异常,请联系管理员－某某公司</title>` +
		`<script src="/ext/adapter/jquery/jquery.js"></script></head><body>` +
		`<table><tr><td>页面地址"/druid/index.html"未找到,/druid/index.html</td></tr></table></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(errPage))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	if got := ProbeActuator(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second}); len(got) != 0 {
		t.Fatalf("通用错误页被误判为 Actuator/Druid 暴露：%+v", got)
	}
	if got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second}); len(got) != 0 {
		t.Fatalf("通用错误页被误判为运行日志泄露：%+v", got)
	}
}

// 2) 真正的 Druid 控制台（HTML）仍要能检出。
func TestFP2_RealDruidConsole_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/druid/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Druid Stat Index</title></head><body>` +
				`<script>var stat = druid.stat; DruidVersion = "1.2.8";</script></body></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeActuator(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) == 0 {
		t.Fatal("真实 Druid 控制台被误杀，应报出 1 条")
	}
}

// 3) GET 登录页 302 回 "/" 并下发匿名会话 Cookie，不是「未授权签发令牌」。
func TestFP2_BrokenAuth_LoginPageRedirect_NoFP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/login" {
			http.SetCookie(w, &http.Cookie{Name: "ASP.NET_SessionId", Value: "ycrlxqv0wxnbcmolkyvig5jt", Path: "/"})
			w.Header().Set("Location", "/")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte(`<html><head><title>Object moved</title></head><body>Object moved to <a href="/">here</a></body></html>`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/admin/login", Method: "GET"}
	if f, ok := probeBrokenAuth(context.Background(), client, ep, "GET", LogicOptions{Timeout: 5 * time.Second}); ok {
		t.Fatalf("登录页 302 被误判为任意用户登录：%+v", f)
	}
}

// 4) POST 登录接口无凭据返回非空 token，仍要判出来。
func TestFP2_BrokenAuth_RealToken_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/login" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"access_token":"eyJhbGciOiJIUzI1NiJ9.abc123"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/api/login", Method: "POST"}
	if f, ok := probeBrokenAuth(context.Background(), client, ep, "POST", LogicOptions{Timeout: 5 * time.Second}); !ok {
		t.Fatalf("真实无凭据签发 token 的接口被误杀：%+v", f)
	}
}

// 5) 公开银行门户页：导航里的「银行卡」+ 表格不构成未授权访问。
func TestFP2_Unauthorized_PublicSitePage_NoFP(t *testing.T) {
	nav := strings.Repeat(`<a href="/nav">导航</a>`, 15)
	page := `<!DOCTYPE html><html><head><title>外汇牌价-某银行</title><script src="/abp.js"></script></head><body>` +
		nav + `<h1><a href="/yhk">银行卡</a></h1><table><tr><td>美元 7.1</td></tr></table></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/Internation/Exrate/74", Method: "GET"}
	if f, ok := probeUnauthorized(context.Background(), client, ep, "GET", DeepResponse{StatusCode: 200}, LogicOptions{Timeout: 5 * time.Second}); ok {
		t.Fatalf("公开门户页被误判为未授权访问：%+v", f)
	}
}

// 6) 查询表单页（客户ID/姓名/身份证号输入框）不是数据泄露。
func TestFP2_Unauthorized_FormPage_NoFP(t *testing.T) {
	page := `<html><head><title>打印</title></head><body><form method="post"><table>` +
		`<tr><td>客户ID：</td><td><input name="txtkhid" type="text"/></td>` +
		`<td>姓名：</td><td><input name="txtname" type="text"/></td>` +
		`<td>身份证号：</td><td><input name="txtsfzh" type="text"/><input type="submit" value="生成"/></td></tr>` +
		`</table></form></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/print", Method: "GET"}
	if f, ok := probeUnauthorized(context.Background(), client, ep, "GET", DeepResponse{StatusCode: 200}, LogicOptions{Timeout: 5 * time.Second}); ok {
		t.Fatalf("查询表单页被误判为未授权访问：%+v", f)
	}
}

// 7) JSON 接口无凭据返回真实用户数据，仍要判出来。
func TestFP2_Unauthorized_JSONData_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"username":"zhangsan","phone":"13800138000","email":"z@example.com"}}`))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/api/user/list", Method: "GET"}
	if f, ok := probeUnauthorized(context.Background(), client, ep, "GET", DeepResponse{StatusCode: 200}, LogicOptions{Timeout: 5 * time.Second}); !ok {
		t.Fatalf("真实未授权数据接口被误杀：%+v", f)
	}
}

// 8) Tomcat 文档页对 POST 返回文档 HTML（含英文 required），不是写接口缺鉴权。
func TestFP2_UnauthWrite_StaticDocs_NoFP(t *testing.T) {
	doc := `<!DOCTYPE html SYSTEM "about:legacy-compat"><html><head><title>Apache Tomcat 9 - Documentation</title></head>` +
		`<body><p>The config file is required to be placed in ...</p></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(doc))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/docs/config/", Method: "GET"}
	base := DeepResponse{StatusCode: 200}
	if f, ok := ProbeUnauthWrite(context.Background(), client, ep, base, LogicOptions{Timeout: 5 * time.Second}); ok {
		t.Fatalf("静态文档 POST 被误判为写接口缺鉴权：%+v", f)
	}
}

// 9) JSON 写接口空负载返回业务校验错误，仍要判出来。
func TestFP2_UnauthWrite_RealValidation_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":400,"msg":"标题不能为空"}`))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/api/config/save", Method: "GET"}
	if f, ok := ProbeUnauthWrite(context.Background(), client, ep, DeepResponse{StatusCode: 200}, LogicOptions{Timeout: 5 * time.Second}); !ok {
		t.Fatalf("真实未授权写接口被误杀：%+v", f)
	}
}

// 10) 官方 Java 文档链接（含 Java/JavaScript）不是暗链。
func TestFP2_Defacement_JavaDocs_NoFP(t *testing.T) {
	doc := `<!DOCTYPE html><html><head><title>Apache Tomcat 9 - Documentation Index</title></head><body>` +
		`<a href="http://docs.oracle.com/javase/8/docs/api/">Java SE 8 API</a> JavaScript notes.</body></html>`
	resp := DeepResponse{StatusCode: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: doc}
	if reason, ok := DetectDefacement(resp, "http://47.96.249.253:8080/docs/"); ok {
		t.Fatalf("Java 文档页被误判为暗链：%s", reason)
	}
}

// 11) 文档示例 JDBC 连接串（localhost + dbuser/dbpass）不算连接串泄露。
func TestFP2_SourceLeak_DocExample_NoFP(t *testing.T) {
	doc := `<!DOCTYPE html><html><body><pre>jdbc:mysql://localhost:3306/javatest?user=dbuser&amp;password=dbpass</pre></body></html>`
	resp := DeepResponse{StatusCode: 200, Headers: http.Header{"Content-Type": []string{"text/html"}}, Body: doc}
	if reason, ok := DetectSourceOrConnLeak(resp); ok {
		t.Fatalf("文档示例连接串被误判为泄露：%s", reason)
	}
	real := DeepResponse{StatusCode: 200, Headers: http.Header{"Content-Type": []string{"text/plain"}},
		Body: `jdbc:mysql://rm-xxxx.mysql.rds.aliyuncs.com:3306/appdb?user=produser&password=Re@lP@ss2026`}
	if _, ok := DetectSourceOrConnLeak(real); !ok {
		t.Fatal("真实数据库连接串被误杀，应报出")
	}
}

// 12) base64 密文里出现的 AKIA 序列不是硬编码 AccessKey。
func TestFP2_JSKey_Base64_NoFP(t *testing.T) {
	blob := strings.Repeat("Pr4HT", 10) + "AKIARNBJOgLWsAbUEMeg" + strings.Repeat("S9mbV", 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`webpackJsonp([14],function(){var s="` + blob + `";});`))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	if got := ProbeJSKey(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second}); len(got) != 0 {
		t.Fatalf("base64 密文里的 AKIA 被误判为硬编码密钥：%+v", got)
	}
}

// 13) 真正的 apiKey 字面量仍要检出。
func TestFP2_JSKey_RealKey_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`var cfg = { apiKey: "abcdefghijklmnop1234", baseURL: "/api" };`))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeJSKey(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) == 0 {
		t.Fatal("真实硬编码 apiKey 被误杀，应报出")
	}
}

// 14) 13 字节 "Hello, World!" 配 application/zip 不是压缩包暴露；真 zip 仍要检出。
func TestFP2_SensitiveFile_FakeZip_NoFP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/www.zip" {
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write([]byte("Hello, World!"))
			return
		}
		if r.URL.Path == "/backup.zip" {
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write([]byte("PK\x03\x04" + strings.Repeat("A", 120)))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeSensitiveFiles(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 1 || !strings.HasSuffix(got[0].URL, "/backup.zip") {
		t.Fatalf("假 zip 应被过滤、真 zip 应保留，实际：%+v", got)
	}
}

// 15) 错误页只因引用 .js 静态资源不算错误页泄露；真 SQL 报错才算。
func TestFP2_ErrorPage_JSRefOnly_NoFP(t *testing.T) {
	errPage := `<!DOCTYPE html><html><head><title>系统发生错误</title><script src="/static/js/app.js"></script></head>` +
		`<body><h1>系统发生错误</h1><p>请稍后重试</p></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(errPage))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	if got := ProbeErrorPage(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second}); len(got) != 0 {
		t.Fatalf("仅引用 .js 的错误页被误判为泄露：%+v", got)
	}

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<html><body>SQLSTATE[42S02]: Base table or view not found: SQL: SELECT * FROM t_user WHERE id=1 at com.app.UserDao.find(UserDao.java:42)</body></html>`))
	}))
	defer srv2.Close()
	if got := ProbeErrorPage(context.Background(), client, srv2.URL, LogicOptions{Timeout: 5 * time.Second}); len(got) == 0 {
		t.Fatal("真实 SQL/堆栈错误页被误杀，应报出")
	}
}

// 16) 301 跳回自身的认证绕过别名不构成绕过；200 + 受保护数据才算。
func TestFP2_AuthBypass_301Self_NoFP(t *testing.T) {
	resp := DeepResponse{StatusCode: 301, Headers: http.Header{
		"Location":   []string{"https://en.example.com/admin;.js"},
		"Set-Cookie": []string{"PHPSESSID=abc; path=/"},
	}}
	base := DeepResponse{StatusCode: 403}
	if looksLikeBypassSuccess(resp, base) {
		t.Fatal("301 跳转被误判为认证绕过")
	}
	ok200 := DeepResponse{StatusCode: 200, Headers: http.Header{"Content-Type": []string{"application/json"}},
		Body: `{"data":{"username":"admin","phone":"13800138000"}}`}
	if !looksLikeBypassSuccess(ok200, base) {
		t.Fatal("200 + 受保护数据被误杀")
	}
}

// 17) phpinfo 页面（含 open_basedir / include_path 配置项名）对 ?lang=../../ 仍返回
// 同一页面，不是文件包含；只有真的包含到 win.ini/passwd 或 PHP include 报错才算。
func TestFP2_LFI_PhpinfoPage_NoFP(t *testing.T) {
	phpinfoPage := `<!DOCTYPE html><html><head><title>PHP 7.4.33 - phpinfo()</title></head><body>` +
		`<table><tr><td>open_basedir</td><td>no value</td></tr><tr><td>include_path</td><td>.:/usr/share/php</td></tr></table></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		_, _ = w.Write([]byte(phpinfoPage))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	ep := LogicEndpoint{URL: srv.URL + "/?lang=zh", Method: "GET"}
	if f, ok := ProbeLFI(context.Background(), client, ep, LogicOptions{Timeout: 5 * time.Second}); ok {
		t.Fatalf("phpinfo 页面被误判为 LFI：%+v", f)
	}

	realSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		_, _ = w.Write([]byte("[fonts]\r\n[extensions]\r\n"))
	}))
	defer realSrv.Close()
	ep2 := LogicEndpoint{URL: realSrv.URL + "/?lang=zh", Method: "GET"}
	if _, ok := ProbeLFI(context.Background(), client, ep2, LogicOptions{Timeout: 5 * time.Second}); !ok {
		t.Fatal("真实 win.ini 文件包含被误杀，应报出")
	}
}

// 18) 静态 SPA 登录页（POST 直接回显原页面，页面里带 yzm 变量名）不是验证码绕过；
// 真实验证码校验：错验证码返回「验证码错误」，不带验证码返回「密码错误」才判绕过。
func TestFP2_CaptchaBypass_StaticLoginPage_NoFP(t *testing.T) {
	page := `<html><head><title></title></head><body><script>var form={username:"",password:"",yzm:"", err:"密码错误"};</script>` +
		`<input type="password" name="password"></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	if f, ok := ProbeCaptchaBypass(context.Background(), client, srv.URL+"/myweb/login.html", LogicOptions{Timeout: 5 * time.Second}); ok {
		t.Fatalf("静态登录页被误判为验证码绕过：%+v", f)
	}

	realSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.Form.Get("captcha") != "" {
			_, _ = w.Write([]byte("验证码错误"))
			return
		}
		_, _ = w.Write([]byte("密码错误"))
	}))
	defer realSrv.Close()
	if f, ok := ProbeCaptchaBypass(context.Background(), client, realSrv.URL+"/login", LogicOptions{Timeout: 5 * time.Second}); !ok {
		t.Fatalf("真实验证码绕过被误杀：%+v", f)
	}
}
