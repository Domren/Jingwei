package scanner

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLogicProbeWordPress 对真实 WordPress（JW_WP_LAB=http://127.0.0.1:8093）跑逻辑探测。
func TestLogicProbeWordPress(t *testing.T) {
	base := os.Getenv("JW_WP_LAB")
	if base == "" {
		t.Skip("未设 JW_WP_LAB，跳过 WordPress 实测")
	}
	base = strings.TrimRight(base, "/")
	endpoints := []LogicEndpoint{
		{URL: base + "/?rest_route=/wp/v2/users", Method: "GET", Source: "wp"}, // REST 用户枚举（未授权）
		{URL: base + "/wp-login.php", Method: "POST", Source: "wp"},            // 登录错误差分枚举
		{URL: base + "/wp-json/wp/v2/users", Method: "GET", Source: "wp"},
		{URL: base + "/?author=1", Method: "GET", Source: "wp"},
		{URL: base + "/xmlrpc.php", Method: "GET", Source: "wp"},
	}
	findings := LogicProbe(context.Background(), endpoints, LogicOptions{
		Timeout: 12 * time.Second, MaxEndpoints: 50, Concurrency: 4, AllowUpload: false,
		Logf: func(f string, a ...any) { t.Logf(f, a...) },
	})
	kinds := map[string]int{}
	for _, f := range findings {
		kinds[f.Kind]++
		t.Logf("检出 [%s] %s %s", f.Kind, f.Method, f.URL)
	}
	t.Logf("WordPress 检出统计：%v（共 %d 条）", kinds, len(findings))
	if len(findings) == 0 {
		t.Fatal("真实 WordPress 应至少检出一条逻辑漏洞（REST 用户枚举）")
	}
}
