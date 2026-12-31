package scanner

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// API 文档链式探测：解析契约 → 只拦删除/篡改 → 自动尝试 GET/HEAD/POST → 实证业务数据。
func TestAPIChain_OnlyDestructiveBlockedAndPOSTAllowed(t *testing.T) {
	var mu sync.Mutex
	hit := map[string]bool{}
	postBodies := map[string]string{}
	spec := `{
		"openapi":"3.0.0",
		"paths":{
			"/api/user/list":{"get":{"summary":"用户列表","responses":{"200":{"description":"ok"}}}},
			"/api/admin/users/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}},
			"/api/order/pay":{"post":{}},
			"/api/user/search":{"post":{}},
			"/api/system/deleteUser":{"get":{}},
			"/api/system/updateUser":{"post":{}},
			"/api/admin/users2/{id}":{"put":{}}
		}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hit[r.Method+" "+r.URL.Path] = true
		if r.Method == "POST" {
			postBodies[r.URL.Path] = string(body)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v3/api-docs":
			w.Write([]byte(spec))
		case strings.HasPrefix(r.URL.Path, "/api/user/list") || strings.HasPrefix(r.URL.Path, "/api/admin/users/") ||
			r.URL.Path == "/api/order/pay" || r.URL.Path == "/api/user/search":
			w.Write([]byte(`{"code":200,"data":[{"id":1,"username":"alice","phone":"13800138000"}]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	fs, derived := ProbeAPIDocsWithChain(context.Background(), NewDeepClient(5*time.Second), srv.URL,
		LogicOptions{Timeout: 5 * time.Second})
	if !hasKind(fs, LogicAPIDocs) {
		t.Fatalf("应检出 API 文档未授权：%+v", fs)
	}
	verified := 0
	for _, f := range fs {
		if f.Kind == LogicAPIUnauthCall {
			verified++
			if !strings.Contains(f.Detail, "13800138000") {
				t.Errorf("实证调用 detail 应包含真实数据片段：%s", f.Detail)
			}
		}
	}
	if verified < 4 {
		t.Fatalf("应至少实证 4 个接口（含 POST），实际=%d，findings=%+v", verified, fs)
	}
	postDerived := 0
	for _, d := range derived {
		if d.Method == "POST" {
			postDerived++
		}
	}
	if postDerived < 2 {
		t.Fatalf("POST 接口应并入后续探测端点池，实际=%d", postDerived)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, blocked := range []string{"GET /api/system/deleteUser", "POST /api/system/updateUser", "PUT /api/admin/users2/1"} {
		if hit[blocked] {
			t.Fatalf("删除/篡改接口不应被尝试，实际命中=%v", hit)
		}
	}
	for _, allowed := range []string{"POST /api/order/pay", "POST /api/user/search"} {
		if !hit[allowed] {
			t.Fatalf("POST 接口应被自动尝试，缺少 %s，实际命中=%v", allowed, hit)
		}
		if postBodies[allowed[strings.Index(allowed, " ")+1:]] != "{}" {
			t.Fatalf("POST 应只发送空 JSON 对象，实际=%q", postBodies)
		}
	}
}

// 只禁止删除/篡改：写、支付、认证、密钥、配置、文件、日志、命令等词以及 POST 方法不再拦截；
// 仅当参数名表达删除/篡改动作时才跳过。
func TestAPIChain_NonDestructivePathsAndParamsAllowed(t *testing.T) {
	var mu sync.Mutex
	hit := map[string]string{}
	spec := `{"openapi":"3.0.0","paths":{
		"/api/config/get":{"get":{}},
		"/api/logs/list":{"get":{}},
		"/api/file/download":{"get":{}},
		"/api/auth/info":{"get":{}},
		"/api/command/history":{"get":{}},
		"/api/upload/list":{"get":{}},
		"/api/token/status":{"get":{}},
		"/api/user/check":{"get":{"parameters":[{"name":"action","in":"query","required":true,"schema":{"type":"string","enum":["delete"]}}]}},
		"/api/data/query":{"get":{"parameters":[{"name":"op","in":"query","required":true,"schema":{"type":"string","enum":["update"]}}]}}
	}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hit[r.URL.RequestURI()] = r.Method
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v3/api-docs" {
			w.Write([]byte(spec))
			return
		}
		w.Write([]byte(`{"code":200,"data":[{"id":1,"name":"alice"}]}`))
	}))
	defer srv.Close()

	fs, _ := ProbeAPIDocsWithChain(context.Background(), NewDeepClient(5*time.Second), srv.URL,
		LogicOptions{Timeout: 5 * time.Second})
	if !hasKind(fs, LogicAPIDocs) {
		t.Fatalf("应检出 API 文档未授权：%+v", fs)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range []string{
		"/api/config/get", "/api/logs/list", "/api/file/download", "/api/auth/info",
		"/api/command/history", "/api/upload/list", "/api/token/status",
	} {
		if hit[p] == "" {
			t.Fatalf("非删除/篡改路径不应被拦截，缺少 %s，实际命中=%v", p, hit)
		}
	}
	for _, p := range []string{"/api/user/check?action=delete", "/api/data/query?op=update"} {
		if hit[p] != "" {
			t.Fatalf("删除/篡改参数不应发包，实际命中=%s", p)
		}
	}
}

func TestAPIChain_StaticSwaggerUIShellNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/swagger-ui/index.html" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<!DOCTYPE html><html><head><title>Swagger UI</title></head><body><div id="swagger-ui"></div><script src="swagger-ui-bundle.js"></script></body></html>`))
			return
		}
		w.WriteHeader(401)
		w.Write([]byte(`{"code":401,"msg":"未授权"}`))
	}))
	defer srv.Close()

	fs := ProbeAPIDocs(context.Background(), NewDeepClient(5*time.Second), srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(fs) != 0 {
		t.Fatalf("静态 Swagger UI 壳 + 文档端点 401 不应报 API 文档暴露：%+v", fs)
	}
}

func TestAPIChain_ProtectedEndpointsNoUnauthCall(t *testing.T) {
	spec := `{"openapi":"3.0.0","paths":{"/api/user/list":{"get":{}},"/api/menu/list":{"get":{}}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v3/api-docs" {
			w.Write([]byte(spec))
			return
		}
		w.WriteHeader(401)
		w.Write([]byte(`{"code":401,"msg":"请先登录"}`))
	}))
	defer srv.Close()

	fs := ProbeAPIDocs(context.Background(), NewDeepClient(5*time.Second), srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if hasKind(fs, LogicAPIUnauthCall) {
		t.Fatalf("接口均返回 401 不应报未授权调用：%+v", fs)
	}
	if !hasKind(fs, LogicAPIDocs) {
		t.Fatalf("契约本身未授权仍应报 API 文档暴露：%+v", fs)
	}
}

// Knife4j /swagger-resources 指向自定义契约路径（如 /v1/swagger.json）时也要二级链式发现。
func TestAPIChain_SwaggerResourcesCustomSpec(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]bool{}
	spec := `{"openapi":"3.0.0","paths":{
		"/api/system/info":{"get":{}},
		"/api/admin/deleteUser":{"get":{}}
	}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Method+" "+r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/swagger-resources":
			w.Write([]byte(`[{"url":"/v1/swagger.json","name":"CSFramework.WebApi v1","swaggerVersion":"3.0"}]`))
		case "/v1/swagger.json":
			w.Write([]byte(spec))
		case "/api/system/info":
			w.Write([]byte(`{"Data":[{"IP":"10.1.1.1","FileName":"合同.pdf","CreateTime":"2026-10-15"}]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	fs, _ := ProbeAPIDocsWithChain(context.Background(), NewDeepClient(5*time.Second), srv.URL,
		LogicOptions{Timeout: 5 * time.Second})
	if !hasKind(fs, LogicAPIDocs) || !hasKind(fs, LogicAPIUnauthCall) {
		t.Fatalf("应完成 /swagger-resources → /v1/swagger.json → 接口实证调用，实际=%+v", fs)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits["GET /api/admin/deleteUser"] {
		t.Fatalf("高危接口不应被尝试")
	}
}

// 大型契约（>1 MiB）不能被响应体上限截断：115.239.163.146:8001/v2/api-docs 约 1.23 MiB、798 接口，
// 1 MiB 截断会让 json.Unmarshal 失败而漏报整份文档。
func TestAPIChain_LargeSpecNotTruncated(t *testing.T) {
	pad := strings.Repeat("A", 2<<20) // 2 MiB 描述，保证总长超过 1 MiB
	spec := `{"swagger":"2.0","basePath":"/","info":{"title":"big","description":"` + pad + `"},"paths":{` +
		`"/v3/system/admin/mobileDeco/list":{"get":{"summary":"list"}},` +
		`"/v3/goods/front/goods/recommendList":{"get":{"summary":"list"}}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/api-docs" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(spec))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	fs, _ := ProbeAPIDocsWithChain(context.Background(), NewDeepClient(10*time.Second), srv.URL,
		LogicOptions{Timeout: 10 * time.Second})
	if !hasKind(fs, LogicAPIDocs) {
		t.Fatalf("超过 1 MiB 的 Swagger 契约仍应完整解析并报 API 文档暴露，实际=%+v", fs)
	}
}

// 认证绕过：路径归一化确实生效，且绝不发送 PUT/DELETE/PATCH 高危方法。
func TestAuthBypass_EnabledAndNoDangerousMethods(t *testing.T) {
	var mu sync.Mutex
	methods := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods[r.Method] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/.") || r.Header.Get("X-Original-URL") != "" {
			w.Write([]byte(`{"code":200,"data":[{"id":1,"username":"alice","phone":"13800138000"}]}`))
			return
		}
		w.WriteHeader(401)
		w.Write([]byte(`{"code":401,"msg":"未认证"}`))
	}))
	defer srv.Close()

	fs := LogicProbe(context.Background(), []LogicEndpoint{{URL: srv.URL + "/api/admin/users", Method: "GET"}},
		LogicOptions{Timeout: 5 * time.Second})
	if !hasKind(fs, LogicAuthBypass) {
		t.Fatalf("认证绕过描述符启用且应检出路径归一化绕过，实际=%+v", fs)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, m := range []string{"PUT", "DELETE", "PATCH"} {
		if methods[m] {
			t.Fatalf("不应发送高危方法 %s", m)
		}
	}
}

func TestLogicProbe_NoClickjackingOrCookieAttr(t *testing.T) {
	fs := runProbe(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "SESSION", Value: "abc"})
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>home</body></html>`))
	}, []LogicEndpoint{{URL: "BASE/", Method: "GET"}}, LogicOptions{})
	for _, f := range fs {
		if f.Kind == "missing_security_headers" || f.Kind == "cookie_security_missing" {
			t.Fatalf("非逻辑加固类不应出现在逻辑探测结果：%+v", f)
		}
	}
}
