package server

import (
	"strings"
	"testing"
	"time"
)

// WAF 绕过护栏：前两次放行，第三次拒绝；重置后重新放行。
func TestWAFBypassGuardLimits(t *testing.T) {
	g := &wafAttempts{m: map[string][]time.Time{}}
	target := "https://example.com"
	path := "/login"

	for i := 1; i <= maxWAFBypassPerTarget; i++ {
		ok, used, wait := g.AllowWAFBypass(target, path)
		if !ok {
			t.Fatalf("第 %d 次应放行，却被拒绝（used=%d wait=%v）", i, used, wait)
		}
		if used != i {
			t.Fatalf("第 %d 次 used 应为 %d，实际 %d", i, i, used)
		}
	}
	ok, used, wait := g.AllowWAFBypass(target, path)
	if ok {
		t.Fatalf("超过上限后应拒绝，实际放行")
	}
	if used != maxWAFBypassPerTarget {
		t.Fatalf("拒绝时 used 应为 %d，实际 %d", maxWAFBypassPerTarget, used)
	}
	if wait <= 0 {
		t.Fatalf("拒绝时应给出等待时长，实际 %v", wait)
	}

	// 不同路径各自计数，不应互相影响。
	if ok, _, _ := g.AllowWAFBypass(target, "/api"); !ok {
		t.Fatalf("另一路径的首次尝试应放行")
	}

	// 末尾斜杠/大小写视为同一处目标，避免靠改写 target 绕开护栏。
	if ok, _, _ := g.AllowWAFBypass("https://EXAMPLE.com/", path); ok {
		t.Fatalf("大小写/末尾斜杠变体应视为同一目标，仍应被拒绝")
	}

	// 人工重置后重新放行。
	g.ResetWAFBypass(target, path)
	if ok, _, _ := g.AllowWAFBypass(target, path); !ok {
		t.Fatalf("重置后应重新放行")
	}
}

// CDN 识别：CNAME 与响应头两类特征都要命中，普通站点不能误报。
func TestCDNHint(t *testing.T) {
	cases := []struct {
		name    string
		cname   string
		headers map[string]string
		want    bool
	}{
		{"cloudfront cname", "d111.cloudfront.net", nil, true},
		{"kunlun cname", "x.kunluncan.com", nil, true},
		{"cf header", "", map[string]string{"cf-ray": "abc123"}, true},
		{"oss header", "", map[string]string{"x-oss-request-id": "1"}, true},
		{"普通站点", "www.example.com", map[string]string{"server": "nginx"}, false},
		{"空输入", "", nil, false},
	}
	for _, c := range cases {
		got := cdnHint(c.cname, c.headers) != ""
		if got != c.want {
			t.Fatalf("%s: 期望 %v，实际 %v", c.name, c.want, got)
		}
	}
}

// 目标提取：从自然语言里捞域名/IP，过滤掉版本号这类假目标。
func TestExtractScanTargets(t *testing.T) {
	got := extractScanTargets("对 http://demo.example.com:8080/app 和 10.1.2.3 做渗透，参考 v1.2.3 版本")
	joined := ""
	for _, g := range got {
		joined += g + " "
	}
	if len(got) == 0 {
		t.Fatalf("应提取到目标，实际为空")
	}
	hasDemo, hasIP := false, false
	for _, g := range got {
		if strings.Contains(g, "demo.example.com") {
			hasDemo = true
		}
		if strings.Contains(g, "10.1.2.3") {
			hasIP = true
		}
	}
	if !hasDemo || !hasIP {
		t.Fatalf("应同时提取到域名与 IP，实际：%s", joined)
	}
}
