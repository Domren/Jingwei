package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// 2026-12-24 华东实战 100 IP 复核发现的误报回归用例。

func TestRegression_StaticAssetsNotDataOrDefacement(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		ct := "application/javascript"
		body := `window.webpackJsonp.push([{id:1,username:"admin",password:"te***"}]); // BEGIN PRIVATE KEY marker only`
		if strings.HasSuffix(r.URL.Path, ".css") {
			ct = "text/css"
			body = `.x{overflow:hidden;display:none}.m{height:1px}`
		}
		w.Header().Set("Content-Type", ct)
		w.Write([]byte(body))
	}, []LogicEndpoint{
		{URL: "BASE/static/app.js", Method: "GET"},
		{URL: "BASE/static/app.css", Method: "GET"},
	}, LogicOptions{})
	for _, kind := range []string{LogicUnauthorized, LogicAuthBypass, LogicDefacement, LogicCredLeak, LogicRuntimeLog} {
		if hasKind(fs, kind) {
			t.Fatalf("静态资源不应触发 %s：%+v", kind, fs)
		}
	}
}

func TestRegression_CORSRequiresAuthenticatedProtectedData(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(401)
		w.Write([]byte(`{"code":"401","message":"未认证的用户:权限不足。"}`))
	}, []LogicEndpoint{{URL: "BASE/api/protected", Method: "GET"}}, LogicOptions{HighPrivCookie: "session=expired"})
	if hasKind(fs, LogicCORS) {
		t.Fatalf("401 CORS 不应确认高危：%+v", fs)
	}
}

func TestRegression_LoginFailureSignals(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "login"):
			http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "failed-anon"})
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "login.php") {
				w.Write([]byte(`{"code":"401","isOk":false,"msg":"登录访问超时！"}`))
				return
			}
			w.Write([]byte(`{"data":null,"resultCode":500,"resultMsg":"无该用户信息","token":null}`))
		default:
			w.WriteHeader(404)
		}
	}, []LogicEndpoint{
		{URL: "BASE/admin/login", Method: "POST"},
		{URL: "BASE/api/auth/login", Method: "POST"},
	}, LogicOptions{})
	for _, kind := range []string{LogicDefaultCred, LogicCaptchaType, LogicBrokenAuth, LogicOAuthBypass} {
		if hasKind(fs, kind) {
			t.Fatalf("失败登录不应触发 %s：%+v", kind, fs)
		}
	}
}

func TestRegression_SQLInterfaceRejectsServerBusy(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/db/sql" {
			w.Write([]byte(`{"code":500,"result":null,"message":"服务器忙，请稍后再试"}`))
			return
		}
		w.WriteHeader(404)
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	if hasKind(fs, LogicSQLInterface) {
		t.Fatalf("服务器忙不应确认 SQL 接口：%+v", fs)
	}
}

func TestRegression_ActuatorHealthOnlyIsNotHigh(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/actuator/health" {
			w.Write([]byte(`{"status":"UP","groups":["liveness","readiness"]}`))
			return
		}
		w.WriteHeader(404)
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	if hasKind(fs, LogicActuator) {
		t.Fatalf("仅健康状态不应确认 Actuator 高危：%+v", fs)
	}
}

func TestRegression_AccountCreateRequiresRealSuccess(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/system/addUser" {
			w.Write([]byte(`{"code":0,"show":0,"msg":"请求参数缺token","data":[]}`))
			return
		}
		w.WriteHeader(404)
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	if hasKind(fs, LogicAccountCreate) {
		t.Fatalf("缺 token 失败响应不应确认账号创建：%+v", fs)
	}
}

func TestRegression_NormalGrafanaPageNotDefacement(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!doctype html><html><head><title>Grafana</title><style>.preloader{height:100%;overflow:hidden;display:flex}.preloader__logo{width:60px;height:60px}</style></head><body class="theme-dark"><div class="preloader">Loading</div></body></html>`))
	}, []LogicEndpoint{{URL: "BASE/grafana", Method: "GET"}}, LogicOptions{})
	if hasKind(fs, LogicDefacement) {
		t.Fatalf("正常 Grafana 页面不应报暗链：%+v", fs)
	}
}

func TestRegression_ChainAccountCreateLoginThenVertical(t *testing.T) {
	var mu sync.Mutex
	createdUser, createdPass := "", ""
	mux := http.NewServeMux()
	mux.HandleFunc("/api/system/addUser", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		createdUser, createdPass = body["username"], body["password"]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"success":true,"id":5,"msg":"创建成功"}`))
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		u, p := r.Form.Get("username"), r.Form.Get("password")
		if u == "" {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			u, p = body["username"], body["password"]
		}
		mu.Lock()
		ok := u == createdUser && p == createdPass && u != ""
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			w.WriteHeader(401)
			w.Write([]byte(`{"success":false,"msg":"用户名或密码错误"}`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "AUTH", Value: "jw-user-session"})
		w.Write([]byte(`{"success":true,"msg":"登录成功"}`))
	})
	mux.HandleFunc("/api/admin/users", func(w http.ResponseWriter, r *http.Request) {
		if c, _ := r.Cookie("AUTH"); c == nil || c.Value != "jw-user-session" {
			w.WriteHeader(401)
			w.Write([]byte(`{"message":"未认证"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":0,"username":"admin","phone":"13800000000","balance":99999,"userList":[{"id":1,"username":"a"}]}`))
	})
	// 其余探针端点不存在
	srv := httptest.NewServer(mux)
	defer srv.Close()
	eps := []LogicEndpoint{
		{URL: srv.URL + "/api/system/addUser", Method: "POST"},
		{URL: srv.URL + "/api/login", Method: "POST"},
		{URL: srv.URL + "/api/admin/users", Method: "GET"},
		{URL: srv.URL + "/", Method: "GET"},
	}
	fs := LogicProbe(context.Background(), eps, LogicOptions{Timeout: 5 * time.Second})
	if !hasKind(fs, LogicAccountCreate) {
		t.Fatalf("未检出账号创建：%+v", fs)
	}
	foundChain := false
	for _, f := range fs {
		if f.Kind == LogicVertical && strings.Contains(f.Chain, "测试账号登录") && strings.Contains(f.Chain, "垂直越权") {
			foundChain = true
		}
	}
	if !foundChain {
		t.Fatalf("未检出账号创建→登录→垂直越权链：%+v", fs)
	}
}
