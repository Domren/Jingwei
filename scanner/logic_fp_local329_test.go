package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 本地 500 Web 资产逻辑探测 329 条 findings 逐条复核后暴露的误报回归用例。
func TestLocal329_CatchAllLogin302NotDefaultCred(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 任意路径/任意凭据一律 302 + JSESSIONID（实测 218.75.118.170:10086 等 4 个 host）
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "A1B2C3D4E5F6"})
		w.Header().Set("Location", "/index.do")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	fs := LogicProbe(context.Background(), []LogicEndpoint{{URL: srv.URL + "/login", Method: "GET"}},
		LogicOptions{Timeout: 5 * time.Second})
	for _, f := range fs {
		if f.Kind == LogicDefaultCred || f.Kind == LogicCaptchaType || f.Kind == LogicBrokenAuth {
			t.Fatalf("catch-all 302 不应判登录接管/验证码绕过/任意用户登录：%+v", f)
		}
	}
}

func TestLocal329_AnonymousGuestNotProtectedData(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code":200,"message":"success","data":{"id":2,"username":"guest","password":"","base_path":"/vol1/1000/软件","role":1,"disabled":false}}`))
	}, []LogicEndpoint{{URL: "BASE/api/me", Method: "GET"}}, LogicOptions{})
	if hasKind(fs, LogicUnauthorized) {
		t.Fatalf("匿名 guest 身份对象不应判未授权访问：%+v", fs)
	}
}

func TestLocal329_RewriteOnlyWebConfigAndSVGNotSensitive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.HasSuffix(r.URL.Path, "web.config") {
			w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><configuration><system.webServer><staticContent><mimeMap fileExtension=".woff" mimeType="font/x-woff" /></staticContent><rewrite><rules><rule name="vue" /></rules></rewrite></system.webServer></configuration>`))
			return
		}
		w.Write([]byte(`<!DOCTYPE html><html><body><svg width="418" height="291"><rect width="418" height="291"/></svg></body></html>`))
	}))
	defer srv.Close()

	fs := ProbeSensitiveFiles(context.Background(), NewDeepClient(5*time.Second), srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(fs) != 0 {
		t.Fatalf("仅 rewrite 的 web.config 与 SVG 占位页不应判敏感文件暴露：%+v", fs)
	}
}

func TestLocal329_NormalSiteLinksAndFormActionNotDefacementOrFixation(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// 正常官网：隐藏下拉菜单、隐藏表单字段、外链 CSS/JS、form action 回显 URL 参数
		w.Write([]byte(`<html><head><link rel="stylesheet" href="https://www.sxsjttz.cn/static/css/common.css"></head><body>
		<div style="display:none"><a href="https://www.sxsjttz.cn/about">关于我们</a></div>
		<form action="./?sid=jwfixationprobe7731" method="post"><input type="hidden" name="csrf" value="1"></form>
		</body></html>`))
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	for _, kind := range []string{LogicDefacement, LogicSessionFix} {
		if hasKind(fs, kind) {
			t.Fatalf("正常站点外链/表单 action 不应判 %s：%+v", kind, fs)
		}
	}
}

func TestLocal329_ConfigJsWithoutCredentialsNotBackupExposure(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte(`/** SERVER_IP: 后端服务IP */ const config = { SERVER_IP: 'http://61.175.245.230', SERVER_PORT: '5002', SOCKET_PORT: '9060', PATH: '' }`))
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	if hasKind(fs, LogicBackupFile) {
		t.Fatalf("仅含 SERVER_PORT/SOCKET_PORT 的 config.js 无凭据，不应判配置泄露：%+v", fs)
	}
}

func TestLocal329_WCFHelpPageNotDirListing(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<HTML><HEAD><link rel="alternate" type="text/xml" href="http://localhost:12044/?disco"/></HEAD><BODY><PRE>svcutil.exe <A HREF="http://localhost:12044/?wsdl">http://localhost:12044/?wsdl</A></PRE></BODY></HTML>`))
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	if hasKind(fs, LogicDirListing) {
		t.Fatalf("WCF 服务帮助页不应判目录浏览：%+v", fs)
	}
}

func TestLocal329_StaticJSUserEnumStringsNotEnumeration(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><script>if(rs==0) formMessage('登录账户不存在'); else formMessage('登录密码错误');</script>
		<form><input name="username"><input name="password" type="password"></form></html>`))
	}, []LogicEndpoint{{URL: "BASE/login", Method: "POST"}}, LogicOptions{})
	if hasKind(fs, LogicUserEnum) {
		t.Fatalf("静态 JS 同时含两种提示文案不应判账号枚举：%+v", fs)
	}
}
