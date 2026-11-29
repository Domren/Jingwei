package report

import (
	"strings"
	"time"
	"testing"
)

func TestIsCompleteHTTPRequest(t *testing.T) {
	complete := []string{
		"GET /fixture HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n",
		"POST /login HTTP/1.1\nHost: x\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 9\n\nu=user&p=1",
	}
	incomplete := []string{
		"",
		"curl http://192.0.2.10/fixture",
		"GET /fixture HTTP/1.1",                     // 只有请求行
		"GET /fixture HTTP/1.1\r\nHost: x",          // 无头体分界空行
		"GET /fixture",                               // 无 HTTP 版本
		"Host: x\r\n\r\n",                           // 无请求行
	}
	for _, s := range complete {
		if !IsCompleteHTTPRequest(s) {
			t.Errorf("expected COMPLETE: %q", s)
		}
	}
	for _, s := range incomplete {
		if IsCompleteHTTPRequest(s) {
			t.Errorf("expected INCOMPLETE: %q", s)
		}
	}
}

// 报告渲染：curl / 简略请求不得出现在 PoC 里当可重放报文。
func TestP22ReportNeverShowsCurlAsPOC(t *testing.T) {
	in := FindingReportInput{
		Name: "SQL 注入", VulnClass: "sqli", Severity: "high", Status: "confirmed",
		Summary: "id 参数可注入", Evidence: "curl http://x/?id=1", Confidence: "observed",
		Curl: "curl -i 'http://192.0.2.10/vuln?id=1%20union%20select'",
		// HTTPRequest 为空 → 走"未采集到"分支，以前会渲染 Curl 为 bash 块。
		GeneratedAt: time.Now(),
	}
	md := BuildFindingReport(in)
	if strings.Contains(md, "### 复现命令") {
		t.Fatalf("curl 不得作为 PoC 复现命令展示：\n%s", md)
	}
	if strings.Contains(md, "curl -i") {
		t.Fatalf("报告里不应出现 curl POC：\n%s", md)
	}
	if !strings.Contains(md, "未采集到完整请求报文") {
		t.Fatalf("应显式标注未采集到完整请求：\n%s", md)
	}

	// 简略请求也不得冒充原始报文。
	in.HTTPRequest = "GET /vuln?id=1 HTTP/1.1"
	md = BuildFindingReport(in)
	if strings.Contains(md, "```http\nGET /vuln?id=1 HTTP/1.1\n```") {
		t.Fatalf("简略请求不得作为完整报文输出：\n%s", md)
	}
	if !strings.Contains(md, "PoC 不可直接重放") {
		t.Fatalf("应标注不可重放：\n%s", md)
	}

	// 完整报文必须原样保留。
	in.HTTPRequest = "GET /vuln?id=1 HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n"
	md = BuildFindingReport(in)
	if !strings.Contains(md, "Host: 192.0.2.10") {
		t.Fatalf("完整请求报文应原样写入报告：\n%s", md)
	}
}
