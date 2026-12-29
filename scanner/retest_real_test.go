package scanner

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestRetestRealVulns(t *testing.T) {
	if os.Getenv("JW_RETEST") == "" {
		t.Skip("未设 JW_RETEST，跳过真实漏洞复测")
	}
	origins := []string{
		"http://www.cndilou.cn",
		"https://dxzj10000.cn",
		"http://interface.rxmes.com",
		"https://wechat.shaoxinggaohe.com",
		"http://www.xozcc.cn",
		"https://iot.zjboye.cn",
		"https://fkm.changhaijyt.com",
		"https://app.smart-shirts.com.cn",
		"https://china-ox.com",
		"http://banchuan.net",
		"http://sxhongda.com",
		"http://dongfangyuan-1999.top:50003",
		"https://www.lajoson.com",
		"http://www.zjedward.com",
		"http://pay-api.ezjld.com",
		"http://60.190.212.250:82",
		"http://www.emperry.com",
		"http://img.zjhbzn.com",
	}
	opts := LogicOptions{
		Concurrency:  6,
		Timeout:      12 * time.Second,
		MaxEndpoints: 200,
		AllowUpload:  true,
	}
	ctx := context.Background()
	totalFindings := 0
	for i, origin := range origins {
		if ctx.Err() != nil {
			break
		}
		eps := []LogicEndpoint{{URL: origin, Method: "GET", Source: "retest"}}
		findings := LogicProbe(ctx, eps, opts)
		if len(findings) > 0 {
			totalFindings += len(findings)
			for _, f := range findings {
				fmt.Printf("[RETEST %d/%d] %s -> %s: %s (severity=%s)\n", i+1, len(origins), origin, f.Kind, f.Title, f.Severity)
				fmt.Printf("  Detail: %s\n", f.Detail)
			}
		} else {
			fmt.Printf("[RETEST %d/%d] %s -> 0 findings\n", i+1, len(origins), origin)
		}
	}
	fmt.Printf("\n[RETEST] Total findings: %d\n", totalFindings)
}
