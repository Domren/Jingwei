package scanner

import (
	"strings"
	"testing"
)

// TestExtractJSEndpointsConcat 验证字符串拼接还原（LinkFinder 做不到、本实现补齐的部分）。
func TestExtractJSEndpointsConcat(t *testing.T) {
	js := `
		axios.get("/api/user/" + id);
		axios.post("/api/order/" + oid + "/detail");
		fetch("/api/admin/list");
	`
	eps := ExtractJSEndpoints(js, "https://shop.example.com")
	want := []string{
		"https://shop.example.com/api/user/{id}",
		"https://shop.example.com/api/order/{id}/detail",
		"https://shop.example.com/api/admin/list",
	}
	for _, w := range want {
		if !containsEndpoint(eps, w) {
			t.Fatalf("缺少拼接还原端点 %s，实际=%v", w, eps)
		}
	}
}

// TestExtractJSEndpointsBaseURL 验证 baseURL 配置 + 相对路径拼接。
func TestExtractJSEndpointsBaseURL(t *testing.T) {
	js := `
		const http = axios.create({ baseURL: "/api/v1" });
		http.get("/user/info");
		http.post("/order/create");
	`
	eps := ExtractJSEndpoints(js, "https://mall.example.com")
	if !containsEndpoint(eps, "https://mall.example.com/api/v1/user/info") {
		t.Fatalf("baseURL 拼接失败，实际=%v", eps)
	}
	if !containsEndpoint(eps, "https://mall.example.com/api/v1/order/create") {
		t.Fatalf("baseURL 拼接失败，实际=%v", eps)
	}
}

// TestExtractJSEndpointsTemplateLiteral 验证模板字面量插值归一。
func TestExtractJSEndpointsTemplateLiteral(t *testing.T) {
	js := "const u = `/api/product/${pid}/sku`;"
	eps := ExtractJSEndpoints(js, "https://x.example.com")
	if !containsEndpoint(eps, "https://x.example.com/api/product/{id}/sku") {
		t.Fatalf("模板字面量归一失败，实际=%v", eps)
	}
}

// TestExtractJSEndpointsSkipsStatic 验证静态资源不计入接口。
func TestExtractJSEndpointsSkipsStatic(t *testing.T) {
	js := `var a="/static/app.css"; var b="/img/logo.png"; var c="/api/real";`
	eps := ExtractJSEndpoints(js, "https://x.example.com")
	for _, e := range eps {
		if strings.HasSuffix(e, ".css") || strings.HasSuffix(e, ".png") {
			t.Fatalf("静态资源不应计入：%s", e)
		}
	}
	if !containsEndpoint(eps, "https://x.example.com/api/real") {
		t.Fatalf("真实接口丢失，实际=%v", eps)
	}
}

// TestExtractJSBaseURL 验证 baseURL 提取。
func TestExtractJSBaseURL(t *testing.T) {
	cases := map[string]string{
		`axios.create({baseURL:"/api"})`:      "/api",
		`baseURL = "https://h.com/api/v2"`:    "/api/v2",
		`var apiBase = "/gateway"`:            "/gateway",
		`no config here`:                      "",
	}
	for js, want := range cases {
		if got := ExtractJSBaseURL(js); got != want {
			t.Fatalf("ExtractJSBaseURL(%q)=%q, want %q", js, got, want)
		}
	}
}

func containsEndpoint(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
