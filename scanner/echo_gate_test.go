package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newDeepClientForTest 构造一个走直连的探测客户端。
func newDeepClientForTest(t *testing.T) *DeepClient {
	t.Helper()
	return NewDeepClient(5 * time.Second)
}

// 蜜罐行为：对任意路径返回 `Yep, I totally found the page: <请求URL>`（text/plain 200）。
// 生产上 qiji.wang:6888 就是这样，fix22 部署后实测仍误报 13 条 —— 这三个探测器
// 的特征正则里含路径关键词，回显的 URL 被当成了命中。
func honeypotEchoServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		// 与真实蜜罐一致：把完整 URL 原样回显
		_, _ = w.Write([]byte("Yep, I totally found the page: " + "http://" + r.Host + r.URL.RequestURI()))
	}))
}

func TestHoneypotEcho_ProbeActuator_NoFalsePositive(t *testing.T) {
	srv := honeypotEchoServer()
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeActuator(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 0 {
		for _, f := range got {
			t.Errorf("蜜罐回显被误判为 actuator 暴露：%s %s\n响应：%s", f.Kind, f.URL, f.Response)
		}
		t.Fatalf("期望 0 条，实得 %d 条", len(got))
	}
}

func TestHoneypotEcho_ProbeRuntimeLog_NoFalsePositive(t *testing.T) {
	srv := honeypotEchoServer()
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 0 {
		for _, f := range got {
			t.Errorf("蜜罐回显被误判为运行日志泄露：%s %s\n响应：%s", f.Kind, f.URL, f.Response)
		}
		t.Fatalf("期望 0 条，实得 %d 条", len(got))
	}
}

func TestHoneypotEcho_ProbeAPIDocs_NoFalsePositive(t *testing.T) {
	srv := honeypotEchoServer()
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeAPIDocs(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 0 {
		for _, f := range got {
			t.Errorf("蜜罐回显被误判为 API 文档暴露：%s %s\n响应：%s", f.Kind, f.URL, f.Response)
		}
		t.Fatalf("期望 0 条，实得 %d 条", len(got))
	}
}

// 反向用例：真实漏洞不能被闸门误杀。
func TestRealActuator_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/actuator/configprops" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"activeProfiles":["prod"],"propertySources":[{"name":"application.yml","properties":{"spring.datasource.url":{"value":"jdbc:mysql://10.0.0.5:3306/app"},"spring.datasource.password":{"value":"s3cret-prod-pw"}}}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeActuator(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) == 0 {
		t.Fatal("真实 Actuator 配置泄露被闸门误杀，应报出 1 条")
	}
	if !strings.Contains(got[0].Detail, "jdbc:mysql://10.0.0.5:3306/app") {
		t.Errorf("应提取出数据库连接串，实际 detail：%s", got[0].Detail)
	}
}

func TestRealAPIDocs_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/api-docs" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"swagger":"2.0","paths":{"/api/user/list":{},"/api/order/detail":{}},"definitions":{}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeAPIDocs(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) == 0 {
		t.Fatal("真实 Swagger 文档暴露被闸门误杀，应报出 1 条")
	}
	if !strings.Contains(got[0].Detail, "/api/user/list") {
		t.Errorf("应提取出实际接口路径，实际 detail：%s", got[0].Detail)
	}
}

func TestRealRuntimeLog_StillDetected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/data/mysql_error_trace.inc" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("[2026-12-28 03:11:02 ERROR] SQLSTATE[42S02]: Base table not found\nSELECT uid FROM t_admin WHERE id=1\nRootPath=/var/www/html/admin.php password=Root#2026"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) == 0 {
		t.Fatal("真实运行日志泄露被闸门误杀，应报出 1 条")
	}
}
