package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 逐规则验证：每条逻辑漏洞规则都有独立靶标，证明「有漏洞必检出」。
// 开源系统没有的漏洞，用自建靶标复现，确保每条规则真实可用。

func runProbe(t *testing.T, h http.HandlerFunc, eps []LogicEndpoint, opts LogicOptions) []LogicFinding {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	for i := range eps {
		eps[i].URL = strings.ReplaceAll(eps[i].URL, "BASE", srv.URL)
	}
	if opts.Timeout == 0 {
		opts.Timeout = 5 * time.Second
	}
	return LogicProbe(context.Background(), eps, opts)
}

func hasKind(fs []LogicFinding, kind string) bool {
	for _, f := range fs {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

func TestRule_Unauthorized(t *testing.T) {
	t.Skip("越权类探测器已按要求停用：判定需高低权会话基线，批量任务不提供该参数，原理上无法成立（生产核验 52 条全部不成立）")
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":1,"username":"alice","email":"a@b.com","phone":"138"}`))
	}, []LogicEndpoint{{URL: "BASE/api/user/info", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicUnauthorized) {
		t.Fatalf("未授权访问规则未检出：%+v", fs)
	}
}

func TestRule_IDOR(t *testing.T) {
	t.Skip("越权类探测器已按要求停用：判定需高低权会话基线，批量任务不提供该参数，原理上无法成立（生产核验 52 条全部不成立）")
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("id") == "1" {
			w.Write([]byte(`{"id":1,"username":"alice","amount":100}`))
		} else {
			w.Write([]byte(`{"id":2,"username":"bob","amount":999}`))
		}
	}, []LogicEndpoint{{URL: "BASE/api/order?id=1", Method: "GET", Cookie: "s=1", Params: []string{"id"}}}, LogicOptions{})
	if !hasKind(fs, LogicIDOR) {
		t.Fatalf("IDOR 规则未检出：%+v", fs)
	}
}

func TestRule_Vertical(t *testing.T) {
	t.Skip("越权类探测器已按要求停用：判定需高低权会话基线，批量任务不提供该参数，原理上无法成立（生产核验 52 条全部不成立）")
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":0,"username":"admin","total_users":3,"管理后台":true}`))
	}, []LogicEndpoint{{URL: "BASE/api/admin/dashboard", Method: "GET", Cookie: "low=1"}}, LogicOptions{LowPrivCookie: "low=1"})
	if !hasKind(fs, LogicVertical) {
		t.Fatalf("垂直越权规则未检出：%+v", fs)
	}
}

func TestRule_AuthBypass(t *testing.T) {
	t.Skip("越权类探测器已按要求停用：判定需高低权会话基线，批量任务不提供该参数，原理上无法成立（生产核验 52 条全部不成立）")
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/console") {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":0,"username":"admin","employees":3}`))
	}, []LogicEndpoint{{URL: "BASE/api/admin/console", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicAuthBypass) {
		t.Fatalf("认证绕过规则未检出：%+v", fs)
	}
}

func TestRule_Upload(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"url":"/files/x.txt"}`))
	}, []LogicEndpoint{{URL: "BASE/api/upload", Method: "POST"}}, LogicOptions{AllowUpload: true})
	if !hasKind(fs, LogicUpload) {
		t.Fatalf("未授权上传规则未检出：%+v", fs)
	}
}

func TestRule_BrokenAuth(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "S", Value: "x"})
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"token":"eyJhbGciOiJIUzI1NiJ9.abc.def"}`))
	}, []LogicEndpoint{{URL: "BASE/login", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicBrokenAuth) {
		t.Fatalf("未授权令牌规则未检出：%+v", fs)
	}
}

func TestRule_CredLeak(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":3,"username":"admin","password":"123456","email":"a@b.com"}`))
	}, []LogicEndpoint{{URL: "BASE/api/admin/users", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicCredLeak) {
		t.Fatalf("凭据泄露规则未检出：%+v", fs)
	}
}

func TestRule_CredLogin(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/admin/users" {
			w.Write([]byte(`{"id":3,"username":"admin","password":"123456"}`))
			return
		}
		// 登录端点：admin/123456 成功
		if r.FormValue("username") == "admin" && r.FormValue("password") == "123456" {
			http.SetCookie(w, &http.Cookie{Name: "SESS", Value: "ok"})
			w.Write([]byte(`{"ok":true,"url":"main.php"}`))
			return
		}
		w.Write([]byte(`{"ok":false,"msg":"用户名或密码错误"}`))
	}, []LogicEndpoint{{URL: "BASE/api/admin/users", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicCredLogin) {
		t.Fatalf("凭据登录接管规则未检出：%+v", fs)
	}
}

func TestRule_InfoLeak(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(500)
		w.Write([]byte(`<pre>Fatal error: at /www/wwwroot/shop/app/Article.php line 45</pre><table><tr><td>DOCUMENT_ROOT</td><td>/www/wwwroot/shop</td></tr></table>`))
	}, []LogicEndpoint{{URL: "BASE/index/article", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicInfoLeak) {
		t.Fatalf("信息泄露规则未检出：%+v", fs)
	}
}

func TestRule_SensitiveFile(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/config" {
			w.Write([]byte("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@github.com:x/y.git\n"))
			return
		}
		w.WriteHeader(404)
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicSensitiveFile) {
		t.Fatalf("敏感文件规则未检出：%+v", fs)
	}
}

func TestRule_HardcodedSecret(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte(`var cfg={accessKeyId:"LTAI5tExampleAccessKey",accessKeySecret:"abcdef1234567890abcdef1234567890"};`))
	}, []LogicEndpoint{{URL: "BASE/static/config.js", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicHardcodedSecret) {
		t.Fatalf("硬编码密钥规则未检出：%+v", fs)
	}
}

func TestRule_APIDocs(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/api-docs" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"swagger":"2.0","paths":{"/api/user":{"get":{}}}}`))
			return
		}
		w.WriteHeader(404)
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicAPIDocs) {
		t.Fatalf("API文档规则未检出：%+v", fs)
	}
}

func TestRule_UserEnum(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.FormValue("username") == "admin" {
			w.Write([]byte(`{"message":"密码错误"}`))
		} else {
			w.Write([]byte(`{"message":"账号不存在"}`))
		}
	}, []LogicEndpoint{{URL: "BASE/api/auth/login", Method: "POST"}}, LogicOptions{})
	if !hasKind(fs, LogicUserEnum) {
		t.Fatalf("账号枚举规则未检出：%+v", fs)
	}
}

func TestRule_CaptchaWeak(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "verifycode", Value: "w2va"})
		w.Write([]byte("GIF89a"))
	}, []LogicEndpoint{{URL: "BASE/captcha.php", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicCaptchaWeak) {
		t.Fatalf("验证码缺陷规则未检出：%+v", fs)
	}
}

func TestRule_DefaultCred(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.FormValue("username") == "admin" && r.FormValue("password") == "admin123" {
			http.SetCookie(w, &http.Cookie{Name: "ADMIN", Value: "x"})
			w.Write([]byte(`{"code":0,"success":true,"token":"t"}`))
			return
		}
		w.Write([]byte(`{"code":500,"msg":"用户名或密码错误"}`))
	}, []LogicEndpoint{{URL: "BASE/admin/login", Method: "POST"}}, LogicOptions{})
	if !hasKind(fs, LogicDefaultCred) {
		t.Fatalf("默认口令规则未检出：%+v", fs)
	}
}

func TestRule_CORS(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":1,"username":"admin","email":"a@b.com"}`))
	}, []LogicEndpoint{{URL: "BASE/api/data", Method: "GET"}}, LogicOptions{HighPrivCookie: "session=valid"})
	if !hasKind(fs, LogicCORS) {
		t.Fatalf("CORS规则未检出：%+v", fs)
	}
}

func TestRule_XFFBypass(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		if xff := r.Header.Get("X-Forwarded-For"); xff == "127.0.0.1" || xff == "10.0.0.1" || xff == "192.168.1.1" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"id":0,"username":"admin","teachers":["张"]}`))
			return
		}
		w.WriteHeader(403)
		w.Write([]byte(`{"error":"forbidden"}`))
	}, []LogicEndpoint{{URL: "BASE/internal/roster", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicXFFBypass) {
		t.Fatalf("XFF绕过规则未检出：%+v", fs)
	}
}

func TestRule_FileRead(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		fn := r.URL.Query().Get("filename")
		if strings.Contains(fn, "passwd") && strings.Contains(fn, "../") {
			w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
			return
		}
		w.WriteHeader(404)
	}, []LogicEndpoint{{URL: "BASE/api/file/download?filename=a.txt", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicFileRead) {
		t.Fatalf("文件读取规则未检出：%+v", fs)
	}
}

func TestRule_CaptchaBypass(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		hasCaptcha := false
		for k := range r.Form {
			if k == "captcha" || k == "checkCode" || k == "verifycode" {
				hasCaptcha = true
			}
		}
		if hasCaptcha {
			w.Write([]byte(`{"msg":"验证码错误"}`))
			return
		}
		if r.FormValue("username") == "admin" {
			w.Write([]byte(`{"msg":"密码错误"}`))
		} else {
			w.Write([]byte(`{"msg":"账号不存在"}`))
		}
	}, []LogicEndpoint{{URL: "BASE/api/login/captcha", Method: "POST"}}, LogicOptions{})
	if !hasKind(fs, LogicCaptchaBypass) {
		t.Fatalf("验证码绕过规则未检出：%+v", fs)
	}
}

func TestRule_SignBypass(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sign := r.URL.Query().Get("sign")
		if sign == "" || sign == "0" || sign == "test" {
			w.Write([]byte(`{"code":0,"success":true,"data":{"id":1,"username":"admin","amount":888}}`))
			return
		}
		w.WriteHeader(403)
		w.Write([]byte(`{"error":"签名错误"}`))
	}, []LogicEndpoint{{URL: "BASE/api/notify?sign=realsign", Method: "GET"}}, LogicOptions{})
	if !hasKind(fs, LogicSignBypass) {
		t.Fatalf("签名绕过规则未检出：%+v", fs)
	}
}

// JS 传参认证绕过：传空值（后端只校验参数存在不校验有效性）
func TestRule_JSParamBypassEmpty(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// 无 sign → 401；sign 存在（哪怕空）→ 200 返回数据
		if _, ok := r.URL.Query()["sign"]; !ok {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Write([]byte(`{"id":1,"username":"admin","email":"a@b.com","data":"机密"}`))
	}, []LogicEndpoint{{URL: "BASE/api/lowcode/data", Method: "GET"}},
		LogicOptions{AuthParams: []string{"sign", "authCode"}})
	if !hasKind(fs, LogicAuthBypass) {
		t.Fatalf("JS传空值绕过规则未检出：%+v", fs)
	}
}

// JS 传参认证绕过：传 JS 硬编码值伪造
func TestRule_JSParamBypassHardcoded(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("authCode") == "hardcoded-secret-123" {
			w.Write([]byte(`{"id":1,"username":"admin","token":"forged","data":"机密"}`))
			return
		}
		w.WriteHeader(403)
		w.Write([]byte(`{"error":"forbidden"}`))
	}, []LogicEndpoint{{URL: "BASE/api/lowcode/data", Method: "GET"}},
		LogicOptions{HardcodedAuth: map[string]string{"authCode": "hardcoded-secret-123"}})
	if !hasKind(fs, LogicAuthBypass) {
		t.Fatalf("JS传硬编码值绕过规则未检出：%+v", fs)
	}
}

// JS 鉴权参数提取
func TestExtractJSAuthParams(t *testing.T) {
	js := `axios.get("/api/data", {params:{sign:s, authCode:code, appId:"101323587"}}); var salt="fixedsalt";`
	params := ExtractJSAuthParams(js)
	want := map[string]bool{"sign": true, "authcode": true, "appid": true, "salt": true}
	for w := range want {
		found := false
		for _, p := range params {
			if p == w {
				found = true
			}
		}
		if !found {
			t.Fatalf("未提取到鉴权参数 %s，实际=%v", w, params)
		}
	}
}

// JS 硬编码鉴权值提取
func TestExtractJSHardcodedAuth(t *testing.T) {
	js := `var salt="fixedsalt123"; var appId="101323587"; var secret="topsecret"; var x="${dynamic}";`
	hc := ExtractJSHardcodedAuth(js)
	if hc["salt"] != "fixedsalt123" {
		t.Fatalf("salt 硬编码提取失败：%v", hc)
	}
	if hc["appid"] != "101323587" {
		t.Fatalf("appId 硬编码提取失败：%v", hc)
	}
	if _, ok := hc["x"]; ok {
		t.Fatalf("动态变量不应被当硬编码：%v", hc)
	}
}
