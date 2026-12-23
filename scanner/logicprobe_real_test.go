package scanner

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLogicProbeRealLab 对真实 OWASP Juice Shop（JW_REAL_LAB=http://127.0.0.1:8092）
// 跑逻辑探测，验证能检出真实系统的逻辑漏洞。未设环境变量则跳过。
func TestLogicProbeRealLab(t *testing.T) {
	base := os.Getenv("JW_REAL_LAB")
	if base == "" {
		t.Skip("未设 JW_REAL_LAB，跳过真实系统实测")
	}
	base = strings.TrimRight(base, "/")

	// Juice Shop 已知逻辑漏洞端点（OWASP API Top 10 场景）
	endpoints := []LogicEndpoint{
		{URL: base + "/rest/user/authentication-details", Method: "GET", Source: "real"}, // 未授权访问用户认证详情
		{URL: base + "/api/Users", Method: "GET", Source: "real"},                        // 未授权用户列表
		{URL: base + "/api/SecurityQuestions", Method: "GET", Source: "real"},            // 未授权安全问题
		{URL: base + "/rest/basket/1", Method: "GET", Source: "real"},                    // 购物篮 IDOR
		{URL: base + "/api/Quantitys", Method: "GET", Source: "real"},
		{URL: base + "/rest/products/search?q=", Method: "GET", Source: "real"},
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
	t.Logf("真实系统 Juice Shop 检出统计：%v（共 %d 条）", kinds, len(findings))
	if len(findings) == 0 {
		t.Fatal("真实系统应至少检出一条逻辑漏洞")
	}
}
