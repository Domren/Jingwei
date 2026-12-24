package scanner

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// 真实验证（非 mock）：certspotter 公开 API 对 github.com 能否拿到子域名。
// 这是端到端确认「CT 备用源真的能工作」，源站可达时才跑，不可达则 skip。
func TestCertspotterLiveAPI(t *testing.T) {
	if os.Getenv("JINGWEI_LIVE_TEST") != "1" {
		t.Skip("live CT API test: set JINGWEI_LIVE_TEST=1 to run (external network + rate limits)")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	// 先探活，不通就 skip（避免把网络问题当成代码 bug）
	resp, err := client.Get("https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names")
	if err != nil {
		t.Skipf("certspotter 不可达，跳过真实验证: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Skipf("certspotter 返回 %d，跳过", resp.StatusCode)
	}

	opts := SubdomainOptions{HTTPClient: client}
	names, err := fetchCertspotterNames(context.Background(), opts, []string{"github.com"})
	if err != nil {
		t.Fatalf("live API 调用失败: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("live API 应返回 github.com 的子域名，得到 0 条")
	}
	// 至少要有一个真的 github.com 子域
	ok := false
	for _, n := range names {
		if len(n) > len("github.com") && (n[len(n)-len("github.com"):] == "github.com") {
			ok = true
			t.Logf("真实拿到子域: %s", n)
			break
		}
	}
	if !ok {
		t.Fatalf("返回的名字不像 github.com 子域: %v", names[:min(5, len(names))])
	}
	t.Logf("certspotter 真实验证通过：拿到 %d 个 github.com 子域", len(names))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
