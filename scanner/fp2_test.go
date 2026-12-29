package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// ---- 误报 1：登录表单页不是「受保护数据」 ----
//
// 生产复现：www.texn.cn/admin/ 返回后台登录页（<table> 布局 + user/password 输入框），
// 被 looksLikeData → logicHasDataField（裸 <table 命中 reDataTableText）判成
// 「绕过鉴权拿到受保护数据」，报 auth_bypass high。实际它恰恰证明端点受保护。

const loginPageHTML = `<html>
<head><title>管理系统</title></head>
<body>
<form method="post" action="index.php">
  <table width="100%" height="377px" border="0">
    <tr><td><div class="bt">后台用户登录</div></td></tr>
    <tr><td><span class="wz">用户名:</span><input type="text" name="user" value="" class="text"></td></tr>
    <tr><td><span class="wz">密码:</span><input type="password" name="password" class="text"></td></tr>
  </table>
</form>
</body></html>`

func TestLoginFormPage_NotLooksLikeData(t *testing.T) {
	resp := DeepResponse{
		StatusCode: http.StatusOK,
		Body:       loginPageHTML,
		Headers:    http.Header{"Content-Type": []string{"text/html; charset=UTF-8"}},
	}
	if looksLikeData(resp) {
		t.Fatal("登录表单页被误判为数据接口：含密码框的页面不是数据泄露证据")
	}
	if !looksLikeLoginOrDeny(resp) {
		t.Fatal("登录表单页应被识别为「受保护端点」")
	}
}

func TestLoginFormPage_AuthBypassNoFalsePositive(t *testing.T) {
	// 基线 /admin 返回 401，变形 /admin/ 返回登录页 —— 这不是绕过。
	var gotVariant string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/" {
			gotVariant = r.URL.Path
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(loginPageHTML))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	client := NewDeepClient(5 * time.Second)
	base := client.Do(context.Background(), DeepRequest{Method: "GET", URL: srv.URL + "/admin", Timeout: 5 * time.Second})
	if base.StatusCode != http.StatusUnauthorized {
		t.Fatalf("基线应为 401，实得 %d", base.StatusCode)
	}
	_, ok := probeAuthBypass(context.Background(), client,
		LogicEndpoint{URL: srv.URL + "/admin"}, "GET", base,
		LogicOptions{Timeout: 5 * time.Second})
	if ok {
		t.Fatalf("登录页被误报为认证绕过（变形路径 %s 确实被请求了）", gotVariant)
	}
}

// 反向：真实绕过（变形路径返回业务数据）仍要检出。
func TestAuthBypass_RealBypassStillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":0,"data":{"user":{"id":1001,"username":"zhangsan","email":"zs@corp.cn","phone":"13800138000"}}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	client := NewDeepClient(5 * time.Second)
	base := client.Do(context.Background(), DeepRequest{Method: "GET", URL: srv.URL + "/admin", Timeout: 5 * time.Second})
	f, ok := probeAuthBypass(context.Background(), client,
		LogicEndpoint{URL: srv.URL + "/admin"}, "GET", base,
		LogicOptions{Timeout: 5 * time.Second})
	if !ok {
		t.Fatal("真实路径归一化绕过被漏检，应报出 1 条")
	}
	if f.Kind != LogicAuthBypass {
		t.Errorf("kind 应为 auth_bypass，实得 %s", f.Kind)
	}
}

// ---- 误报 2：批量赋值必须回显提权字段 ----
//
// 生产复现：www.zgyun.com.cn:3000/api/auth/register 返回
// `{"id":"cmy6...","email":"jw_probe@test.com","name":"jw_probe"}`
// —— 只证明注册成功，完全没证明 role=admin 被接受，却被报成 critical。

func TestMassAssignment_NoEscalationEcho_NoFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"cmy6zgssk000184elcu1o67ts","email":"jw_probe@test.com","name":"jw_probe"}`))
	}))
	defer srv.Close()

	client := NewDeepClient(5 * time.Second)
	got := ProbeMassAssignment(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 0 {
		t.Fatalf("响应未回显提权字段，不应报批量赋值提权，实得 %d 条：%s", len(got), got[0].Detail)
	}
}

func TestMassAssignment_EscalationEchoed_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"data":{"id":"u889","username":"jw_probe_massassign","role":"admin","isAdmin":true}}`))
	}))
	defer srv.Close()

	client := NewDeepClient(5 * time.Second)
	got := ProbeMassAssignment(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) == 0 {
		t.Fatal("响应回显 role=admin，批量赋值提权被漏检")
	}
	if got[0].Severity != "critical" {
		t.Errorf("severity 应为 critical，实得 %s", got[0].Severity)
	}
}

func TestMassAssignmentEscalationProven_Unit(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{`{"id":"cmy6","email":"a@b.c","name":"jw"}`, false},
		{`{"code":0,"msg":"注册成功"}`, false},
		{`{"data":{"id":1,"role":"user"}}`, false},
		{`{"data":{"id":1,"role":"admin"}}`, true},
		{`{"id":1,"isAdmin":true}`, true},
		{`{"id":1,"roles":["admin"]}`, true},
		{`{"id":1,"type":"administrator"}`, true},
		{`{"id":1,"isAdmin":false}`, false},
		{`{"id":1,"role":""}`, false},
		{``, false},
	}
	for _, c := range cases {
		if got := massAssignEscalationProven(c.body); got != c.want {
			t.Errorf("massAssignEscalationProven(%q) = %v, want %v", c.body, got, c.want)
		}
	}
}
