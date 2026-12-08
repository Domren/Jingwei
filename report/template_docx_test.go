package report

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

func TestVulnNameOnlyAndURLDeduplication(t *testing.T) {
	f := &db.DBFinding{Name: "证据交接确认：pv.zmc.link web.config 泄露（finding 764，报文已核实）"}
	if got := vulnNameOnly(f); got != "pv.zmc.link web.config 泄露" {
		t.Fatalf("vulnNameOnly = %q", got)
	}
	if got := plainBrief("证据交接确认：参数 id 可注入（finding 764，探索节点 1，报文已核实 traffic_count=2）。"); got != "参数 id 可注入" {
		t.Fatalf("plainBrief = %q", got)
	}
	got := preferHTTPSURLs([]string{
		"http://x.com/a", "https://x.com/a", "https://x.com/b",
	})
	if len(got) != 2 || got[0] != "https://x.com/a" || got[1] != "https://x.com/b" {
		t.Fatalf("preferHTTPSURLs = %#v", got)
	}
}

func TestRenderTemplateDOCX(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "SQL 注入", VulnClass: "sqli", Severity: "critical",
			EvidenceVerdict: "verified",
			Summary:         "参数 id 直接拼接进 SQL", Report: "## SQL 注入\n参数 id 未过滤。",
			HTTPRequest: "GET /a?id=1 HTTP/1.1\nHost: x.com", HTTPResponse: "HTTP/1.1 200 OK",
			Confidence: "observed",
			TrafficBindings: []db.FindingTrafficBinding{{
				ID: 11, Snapshot: db.TrafficEvidenceSnapshot{URL: "https://x.com/a?id=1", Method: "GET"},
			}},
			Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
				Request: "GET /a?id=1 HTTP/1.1\nHost: x.com", Response: "HTTP/1.1 200 OK",
				Expected: "200", Proves: "参数 id 被直接拼接进 SQL",
			}}}},
		{ID: 2, Name: "命令注入", VulnClass: "rce", Severity: "high",
			EvidenceVerdict: "verified",
			Summary:         "ping 参数可执行命令", Report: "## 命令注入", Confidence: "observed"},
		{ID: 3, Name: "XSS", VulnClass: "xss", Severity: "medium",
			EvidenceVerdict: "verified",
			Summary:         "反射型跨站", Report: "## 反射型 XSS", Confidence: "observed"},
	}
	out, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
		ReportName: "测试报告", GeneratedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), Findings: fs,
		HostLines: []string{"https://ignored.example"},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("zip invalid: %v", err)
	}
	var doc string
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			b, _ := readZipFile(f)
			doc = string(b)
		}
	}
	if doc == "" {
		t.Fatal("missing document.xml")
	}
	checks := []struct {
		label, want string
		min         int
	}{
		{"日期", "2026年12月03日", 1},
		{"漏洞1", "SQL 注入", 1},
		{"漏洞2", "命令注入", 1},
		{"漏洞3", "XSS", 1},
		{"具体URL", "https://x.com/a?id=1", 1},
		{"简要描述", "参数 id 直接拼接进 SQL", 1},
		{"详细步骤", "步骤 1", 1},
		{"步骤证明", "证明：参数 id 被直接拼接进 SQL", 1},
		{"步骤请求", "GET /a?id=1 HTTP/1.1", 1},
		{"步骤响应", "HTTP/1.1 200 OK", 1},
		{"详情2.3", "2.3 XSS", 1},
		{"等级标注", "2.1 SQL 注入（严重）", 1},
		{"等级标注2", "2.2 命令注入（高危）", 1},
		{"等级标注3", "2.3 XSS（中危）", 1},
	}
	for _, c := range checks {
		n := strings.Count(doc, c.want)
		if n < c.min {
			t.Errorf("%s: want >=%d occurrence of %q, got %d", c.label, c.min, c.want, n)
		} else {
			t.Logf("%s: %d", c.label, n)
		}
	}
	// 强约束：描述不得带出完整报告；HostLines 不得进入总结表；截图段落必须移除。
	for _, forbidden := range []string{"参数 id 未过滤", "https://ignored.example", "截图"} {
		if strings.Contains(doc, forbidden) {
			t.Errorf("forbidden content remains: %s", forbidden)
		}
	}
	// 不应残留占位文本
	for _, ph := range []string{"XXXX年XX月XX日", "2.1 XX漏洞", "2.2 XX漏洞", "<w:t>XXX</w:t>"} {
		if strings.Contains(doc, ph) {
			t.Errorf("placeholder remains: %s", ph)
		}
	}
	if n := strings.Count(doc, "漏洞描述"); n < 3 {
		t.Errorf("detail sections: want >=3, got %d", n)
	}
}

// rewriteDocumentXML repacks a DOCX after replacing text in word/document.xml.
func rewriteDocumentXML(t *testing.T, in []byte, old, newText string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		w, err := zw.Create(f.Name)
		if err != nil {
			t.Fatal(err)
		}
		b, err := readZipFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if f.Name == "word/document.xml" {
			b = []byte(strings.ReplaceAll(string(b), old, newText))
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMissingTemplatePlaceholders(t *testing.T) {
	if missing := MissingTemplatePlaceholders(DefaultTemplateDOCX); len(missing) != 0 {
		t.Fatalf("builtin template missing anchors: %v", missing)
	}
	if missing := MissingTemplatePlaceholders([]byte("not a docx")); len(missing) == 0 {
		t.Fatal("expected invalid-docx error")
	}
	broken := rewriteDocumentXML(t, DefaultTemplateDOCX, ">POC</w:t>", ">POC_BROKEN</w:t>")
	missing := MissingTemplatePlaceholders(broken)
	if len(missing) == 0 {
		t.Fatal("expected POC anchor to be reported missing")
	}
	found := false
	for _, m := range missing {
		if strings.Contains(m, "POC") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing list has no POC entry: %v", missing)
	}
}

// 摘要不是报文：用户贴的那种「HTTP/1.1 500 Configuration Error（text/html；…）」
// 必须被判为不可读，真实报文才放行。
func TestReadableHTTPPacket(t *testing.T) {
	proseResp := `HTTP/1.1 500 Configuration Error（text/html；Parser Error，web.config 第 76-80 行：authentication mode="Windows"、identity impersonate="true"，源文件 C:\Oracle\Argus\ArgusWeb\ASP\argus.net\web.config line 78）`
	if readableHTTPResponse(proseResp) {
		t.Fatal("prose summary must not be treated as an HTTP response")
	}
	if readableHTTPResponse("HTTP/1.1 500 Configuration Error") {
		t.Fatal("single-line response with non-standard reason must be rejected")
	}
	if !readableHTTPResponse("HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n\n<html>boom</html>") {
		t.Fatal("real response with headers should be readable")
	}
	if !readableHTTPResponse("HTTP/1.1 200 OK") {
		t.Fatal("single-line standard response should be readable")
	}
	if !readableHTTPRequest("GET /a HTTP/1.1\nHost: x.com") {
		t.Fatal("real request should be readable")
	}
	if readableHTTPRequest("GET /a 未认证返回 200") {
		t.Fatal("prose request must not be treated as HTTP")
	}
}

// 步骤里的摘要响应要被同接口的原始报文替换；拿不到原始报文时明确标注缺失，
// 绝不把摘要当成响应包输出。
func TestStepPacketsReplaceSummary(t *testing.T) {
	rawReq := "GET /a HTTP/1.1\nHost: x.com"
	rawResp := "HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n\n<html>boom</html>"
	f := &db.DBFinding{
		ID: 1, Name: "配置泄露", Severity: "medium", EvidenceVerdict: "verified", Summary: "泄露配置",
		HTTPRequest: rawReq, HTTPResponse: rawResp,
		TrafficBindings: []db.FindingTrafficBinding{{
			ID: 1, Snapshot: db.TrafficEvidenceSnapshot{URL: "https://x.com/a", Method: "GET", Status: 500},
		}},
		EvidencePackets: []db.FindingEvidencePacket{{
			BindingID: 1, Snapshot: db.TrafficEvidenceSnapshot{URL: "https://x.com/a", Method: "GET", Status: 500},
			HTTPRequest: rawReq, HTTPResponse: rawResp, Primary: true,
		}},
		Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
			Request: rawReq, Response: "HTTP/1.1 500 Configuration Error（text/html；Parser Error）",
			Expected: "500", Proves: "触发配置错误",
		}}},
	}
	req, resp := stepPackets(f, f.Reproduction.Steps[0])
	if req != rawReq {
		t.Fatalf("request = %q, want raw request", req)
	}
	if resp != rawResp {
		t.Fatalf("response = %q, want raw response", resp)
	}

	out, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
		GeneratedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), Findings: []*db.DBFinding{f},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	doc := documentXMLOf(t, out)
	if strings.Contains(doc, "Configuration Error（") {
		t.Fatal("prose summary leaked into the document")
	}
	if !strings.Contains(doc, "&lt;html&gt;boom&lt;/html&gt;") {
		t.Fatal("raw response body missing from the document")
	}

	// 无原始报文时：保留请求、标注响应缺失，不写摘要。
	f2 := &db.DBFinding{
		ID: 2, Name: "对照步骤", Severity: "low", EvidenceVerdict: "verified", Summary: "对照",
		Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
			Request: "GET /b HTTP/1.1\nHost: x.com", Response: "HTTP/1.1 302 Found（强制认证）",
			Proves: "对照证明",
		}}},
	}
	out2, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
		GeneratedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), Findings: []*db.DBFinding{f2},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	doc2 := documentXMLOf(t, out2)
	if strings.Contains(doc2, "302 Found（") {
		t.Fatal("prose 302 summary leaked into the document")
	}
	if !strings.Contains(doc2, "未采集到可读的原始 HTTP 响应报文") {
		t.Fatal("missing-response notice not rendered")
	}
}

func documentXMLOf(t *testing.T, docx []byte) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(docx), int64(len(docx)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			b, err := readZipFile(f)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
	}
	t.Fatal("missing word/document.xml")
	return ""
}

// 死约束：即使模板结构不对，导出也必须回退内置模板并输出完整结构。
func TestRenderFallsBackWhenTemplateIncomplete(t *testing.T) {
	broken := rewriteDocumentXML(t, DefaultTemplateDOCX, ">POC</w:t>", ">POC_BROKEN</w:t>")
	broken = rewriteDocumentXML(t, broken, ">2.1 XX漏洞</w:t>", ">2.1 SOMETHING</w:t>")
	out, err := RenderTemplateDOCX(broken, TemplateDOCXInput{
		GeneratedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC),
		Findings: []*db.DBFinding{{
			ID: 1, Name: "SQL 注入", Severity: "high", EvidenceVerdict: "verified", Summary: "参数 id 可注入",
			Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
				Request: "GET /a?id=1 HTTP/1.1\nHost: x.com", Response: "HTTP/1.1 200 OK",
			}}},
		}},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if hasPlaceholderResidue(out) {
		t.Fatal("fallback output still contains placeholder residue")
	}
	doc := documentXMLOf(t, out)
	if !strings.Contains(doc, "2.1 SQL 注入（高危）") {
		t.Fatal("fallback did not use the built-in layout")
	}
	if !strings.Contains(doc, "Consolas") {
		t.Fatal("fallback did not render step cards")
	}
}

// C4 死约束：正文只收「验证通过」的发现，其余一律进附录且写明缺口，
// 正文里不得出现未通过校验的条目。
func TestUnverifiedFindingsGoToAppendix(t *testing.T) {
	verified := &db.DBFinding{
		ID: 1, Name: "SQL 注入", Severity: "high", Summary: "参数 id 可注入",
		EvidenceVerdict: "verified", EvidenceVerdictReason: "报文回显数据库报错",
		Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
			Request: "GET /a?id=1 HTTP/1.1\nHost: x.com", Response: "HTTP/1.1 200 OK",
			Proves: "参数 id 被拼接进 SQL",
		}}},
	}
	unverified := &db.DBFinding{
		ID: 2, Name: "疑似越权", Severity: "medium", Summary: "换个账号能看别人的单",
		EvidenceVerdict:       "unverified",
		EvidenceVerdictReason: "缺少第二个账号的对照报文",
	}
	refuted := &db.DBFinding{
		ID: 3, Name: "疑似目录穿越", Severity: "low", Summary: "路径里带 .. 无回显",
		EvidenceVerdict: "refuted", EvidenceVerdictReason: "响应为 404，未读到目标文件",
	}
	legacy := &db.DBFinding{ID: 4, Name: "存量条目", Severity: "low", Summary: "历史数据"}

	out, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
		GeneratedAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC),
		Findings:    []*db.DBFinding{verified, unverified, refuted, legacy},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	doc := documentXMLOf(t, out)
	idx := strings.Index(doc, "附录 A")
	if idx < 0 {
		t.Fatal("appendix heading missing")
	}
	body, appendix := doc[:idx], doc[idx:]
	if !strings.Contains(body, "SQL 注入") {
		t.Fatal("verified finding missing from body")
	}
	for _, name := range []string{"疑似越权", "疑似目录穿越", "存量条目"} {
		if strings.Contains(body, name) {
			t.Errorf("%s leaked into body", name)
		}
		if !strings.Contains(appendix, name) {
			t.Errorf("%s missing from appendix", name)
		}
	}
	for _, want := range []string{"缺少第二个账号的对照报文", "已排除", "未判定（存量）"} {
		if !strings.Contains(appendix, want) {
			t.Errorf("appendix missing %q", want)
		}
	}
	if hasPlaceholderResidue(out) {
		t.Fatal("appendix output contains placeholder residue")
	}
	// 正文小节编号只按正文条目走，附录不得占用漏洞编号。
	if strings.Contains(body, "2.2 ") {
		t.Error("body contains a second vuln section for non-verified findings")
	}
}
