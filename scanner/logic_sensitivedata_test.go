package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 2026-12-31 口径回归：运行日志未授权泄露 / Git 仓库暴露 / SOAP WSDL 匿名可读
// 必须真正泄露敏感信息（账号口令 / 公民信息三要素）才算漏洞；
// 只有内网 IP、服务器绝对路径、SQL 语句、表名、仓库元数据、WSDL 契约都不算。

func TestSensitiveLeakEvidence_OnlyIPAndPath_NotSensitive(t *testing.T) {
	body := `{"Data":[{"RowGuid":"00196657-7a99-49a6-9285-b27fcb55cc93","UserId":null,"IP":"1.64.33.87",` +
		`"RootPath":"D:\\webapi\\net7.0\\upload\\NewSystemFilepng\\","FileName":"png20240826112200.png"}]}` +
		` 内网 IP：10.1.1.1 路径 /var/www/html/conf/config.php SELECT id FROM t_user`
	if desc, ok := SensitiveLeakEvidence(body); ok {
		t.Fatalf("只有内网 IP/路径/SQL 不应算敏感信息：%s", desc)
	}
}

func TestSensitiveLeakEvidence_Credentials(t *testing.T) {
	cases := []string{
		`{"username":"admin","password":"SuperSecret99"}`,
		`passwd=hunter2abc`,
		`url = https://deploy:Pass@123@git.example.com/app.git`,
		`{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123"}`,
	}
	for _, c := range cases {
		if _, ok := SensitiveLeakEvidence(c); !ok {
			t.Fatalf("凭据应算敏感信息：%s", c)
		}
	}
	// 掩码/占位不算
	for _, c := range []string{`"password":"******"`, `pwd: null`, `password=xxx`, `password: 密码`} {
		if _, ok := SensitiveLeakEvidence(c); ok {
			t.Fatalf("占位/掩码不应算敏感信息：%s", c)
		}
	}
}

func TestSensitiveLeakEvidence_CitizenInfo(t *testing.T) {
	if _, ok := SensitiveLeakEvidence(`{"name":"王小明","idcard":"110101199003071234"}`); !ok {
		t.Fatal("身份证号应算公民信息")
	}
	if _, ok := SensitiveLeakEvidence(`{"realname":"张伟","phone":"13800138000"}`); !ok {
		t.Fatal("姓名+手机号应算公民信息")
	}
	if _, ok := SensitiveLeakEvidence(`手机号：13912345678`); ok {
		t.Fatal("仅一个手机号不足以认定公民信息三要素")
	}
}

func TestRuntimeLog_OnlyIPPath_NoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if strings.Contains(r.URL.Path, "GetLogFiles") {
			_, _ = w.Write([]byte(`{"Data":[{"RowGuid":"00196657","IP":"1.64.33.87","RowGuid2":1,` +
				`"RootPath":"D:\\webapi\\net7.0\\upload\\","FileName":"png20240826112200.png","IP2":"10.1.1.1"}]}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	client := newDeepClientForTest(t)
	got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 0 {
		t.Fatalf("只有内网 IP/绝对路径的运行日志不应再报：%+v", got)
	}
}

func TestRuntimeLog_WithPassword_StillFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if strings.Contains(r.URL.Path, "GetLogFiles") {
			_, _ = w.Write([]byte(`{"Data":[{"RowGuid":"00196657","RowGuidText":"日志",` +
				`"msg":"login failed user=admin password=SuperSecret99"}]}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	client := newDeepClientForTest(t)
	got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) == 0 {
		t.Fatal("日志含账号口令应继续报出")
	}
	if !strings.Contains(got[0].Detail, "账号口令") {
		t.Fatalf("命中说明应写明敏感信息：%s", got[0].Detail)
	}
}

func TestSOAP_WSDLWithoutSensitive_NoFinding(t *testing.T) {
	wsdl := `<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="http://example.com/oa">
  <wsdl:portType name="HrService"></wsdl:portType>
  <wsdl:service name="HrService"></wsdl:service>
</wsdl:definitions>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = w.Write([]byte(wsdl))
	}))
	defer srv.Close()
	client := newDeepClientForTest(t)
	got := ProbeSOAP(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 0 {
		t.Fatalf("WSDL 无敏感信息不应再报 SOAP 暴露：%+v", got)
	}
}

func TestGitExposure_NoSensitive_NoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		switch r.URL.Path {
		case "/.git/config":
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n[push]\n\tdefault = nothing\n"))
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	client := newDeepClientForTest(t)
	got := ProbeSensitiveFiles(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	for _, f := range got {
		if strings.Contains(f.URL, ".git/") {
			t.Fatalf("Git 配置只有仓库元数据、无敏感信息不应再报：%+v", f)
		}
	}
}

func TestGitExposure_WithCredential_StillFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		switch r.URL.Path {
		case "/.git/config":
			_, _ = w.Write([]byte("[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://deploy:Pass%40123@git.example.com/app.git\n"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	client := newDeepClientForTest(t)
	got := ProbeSensitiveFiles(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	found := false
	for _, f := range got {
		if strings.HasSuffix(f.URL, "/.git/config") {
			found = true
		}
	}
	if !found {
		t.Fatal("Git 配置内嵌凭据应继续报出")
	}
}
