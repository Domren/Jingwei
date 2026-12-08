package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// D5 golden test：一份报告里同时存在三档判定与三个来源类别，
// 一次性钉死交付形态——三态各归其位、锚点零残留、推断参数单列成节。
func TestGoldenReportThreeStatesAndInferredSources(t *testing.T) {
	at := time.Date(2026, 12, 8, 0, 0, 0, 0, time.FixedZone("CST", 8*3600))
	body := &db.DBFinding{
		ID: 1, Name: "搜索接口 SQL 注入", VulnClass: "sqli", Severity: "critical",
		Summary: "关键字参数直接拼接进 SQL 语句", AssetURL: "https://hr.example.com/search",
		EvidenceVerdict: "verified", EvidenceVerdictReason: "响应回显数据库报错与表结构",
		Analysis: "影响：可读取候选人身份证与手机号。\n边界：只读，未验证写入权限。",
		Evidence: "第一次：' 触发 500；第二次：' OR 1=1-- 返回全部记录。",
		Reproduction: &db.Reproduction{
			Steps: []db.ReproStep{{
				Request:  "GET /search?kw=1%27+OR+1%3D1-- HTTP/1.1\r\nHost: hr.example.com\r\n\r\n",
				Response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<tr><td>张三</td></tr>",
				Expected: "返回全部候选人", Proves: "布尔条件被当作 SQL 执行",
			}},
			ParamSources: []db.ParamSource{
				{Name: "kw", Value: "1' OR 1=1--", Source: "form", URL: "https://hr.example.com/search"},
				{Name: "csrf", Source: "js", JSFile: "https://hr.example.com/static/app.js",
					Snippet: "form.append('csrf', window.__csrf)"},
				{Name: "tenant", Value: "1201", Inferred: true, InferredReason: "页面未出现该字段，按接口返回体推断"},
			},
			Rationale: db.RationaleBlock{WhyTarget: "公网可达", WhyParam: "kw 参与 SQL 拼接", Impact: "泄露候选人信息"},
		},
	}
	appendixOnly := &db.DBFinding{
		ID: 2, Name: "疑似存储型 XSS", Severity: "medium", Summary: "备注字段回显未转义",
		EvidenceVerdict: "unverified", EvidenceVerdictReason: "只有一个账号的报文，缺少第二账号对照",
	}
	refuted := &db.DBFinding{
		ID: 3, Name: "疑似目录穿越", Severity: "low", Summary: "路径带 ../ 无回显",
		EvidenceVerdict: "refuted", EvidenceVerdictReason: "服务端返回 404，未读到目标文件",
	}

	out, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
		ReportName: "金标准报告", GeneratedAt: at,
		Findings: []*db.DBFinding{refuted, body, appendixOnly},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	doc := documentXMLOf(t, out)

	// 1) 锚点零残留：出现任何一个都说明模板与渲染没对齐。
	if hasPlaceholderResidue(out) {
		t.Fatal("placeholder residue remains")
	}
	for _, ph := range []string{"XXXX年XX月XX日", "XX漏洞", "XXX", "POC"} {
		if strings.Contains(doc, ">"+ph+"</w:t>") {
			t.Fatalf("anchor %q survived rendering", ph)
		}
	}

	// 2) 三态各归其位。
	appendixAt := strings.Index(doc, "附录 A")
	if appendixAt < 0 {
		t.Fatal("appendix heading missing")
	}
	main, appendix := doc[:appendixAt], doc[appendixAt:]
	if !strings.Contains(main, "2.1 搜索接口 SQL 注入（严重）") {
		t.Fatal("verified finding is not section 2.1")
	}
	for _, name := range []string{"疑似存储型 XSS", "疑似目录穿越"} {
		if strings.Contains(main, name) {
			t.Errorf("%s leaked into the body", name)
		}
		if !strings.Contains(appendix, name) {
			t.Errorf("%s missing from the appendix", name)
		}
	}
	if !strings.Contains(appendix, "缺少第二账号对照") || !strings.Contains(appendix, "已排除") {
		t.Fatal("appendix lost the per-finding verdict reason")
	}

	// 3) 参数来源：表里有报文来源、js 来源给出文件与片段，推断项单列成节。
	if !strings.Contains(main, "参数来源") {
		t.Fatal("param source section missing")
	}
	if !strings.Contains(main, "https://hr.example.com/static/app.js") {
		t.Fatal("js param source lacks the script file")
	}
	if !strings.Contains(main, "片段：") || !strings.Contains(main, "window.__csrf") {
		t.Fatal("js param source lacks the matching snippet")
	}
	inferredLabel := "无来源参数（模型推断，复核时优先核对）"
	if !strings.Contains(main, inferredLabel) {
		t.Fatal("inferred param block missing")
	}
	// 推断项只出现在那一节里，不能混进「有来源」表格冒充出处。
	beforeInferred := main[:strings.Index(main, inferredLabel)]
	if strings.Contains(beforeInferred, "按接口返回体推断") {
		t.Fatal("inferred param leaked into the sourced table")
	}

	// 4) 正文里该有的内容一个都不能少。
	for _, want := range []string{"影响：可读取候选人身份证与手机号", "分析补充（入库时固化，导出不再生成）",
		"证明：布尔条件被当作 SQL 执行", "证据摘录"} {
		if !strings.Contains(main, want) {
			t.Errorf("body missing %q", want)
		}
	}
}
