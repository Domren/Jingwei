package scanner

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// 真实验证（非 mock）：SSLBoard 公开接口对 baidu.com 能否拿到子域名。
// 外网不可达时 skip，不当成代码 bug。
func TestSSLBoardLiveAPI(t *testing.T) {
	if os.Getenv("JINGWEI_LIVE_TEST") != "1" {
		t.Skip("live CT API test: set JINGWEI_LIVE_TEST=1 to run (external network + rate limits)")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get("https://sslboard.com/api/subdomains?domain=example.com")
	if err != nil {
		t.Skipf("SSLBoard 不可达，跳过真实验证: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Skipf("SSLBoard 返回 %d，跳过", resp.StatusCode)
	}

	names, err := fetchSSLBoardNames(context.Background(), SubdomainOptions{HTTPClient: client}, []string{"baidu.com"})
	if err != nil {
		t.Fatalf("live API 失败: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("SSLBoard live API 应返回 baidu.com 子域，得到 0 条")
	}
	ok := false
	for _, n := range names {
		if len(n) > len("baidu.com") && n[len(n)-len("baidu.com"):] == "baidu.com" {
			ok = true
			t.Logf("真实拿到子域: %s", n)
			break
		}
	}
	if !ok {
		t.Fatalf("返回的名字不像 baidu.com 子域: %v", names[:min(5, len(names))])
	}
	t.Logf("SSLBoard 真实验证通过：拿到 %d 个 baidu.com 子域", len(names))
}
