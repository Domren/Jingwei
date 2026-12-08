package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// D2：分析补充是「入库时固化的一段文字」，导出只把它印出来——
// 有就写一节，没有就整节不出现，绝不在渲染时现编。
func TestAnalysisRenderedFromStoredText(t *testing.T) {
	base := func(analysis string) *db.DBFinding {
		return &db.DBFinding{
			ID: 1, Name: "SQL 注入", Severity: "high", Summary: "参数 id 可注入",
			EvidenceVerdict: "verified", Analysis: analysis,
			Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
				Request: "GET /a?id=1 HTTP/1.1\nHost: x.com", Response: "HTTP/1.1 200 OK",
				Proves: "参数 id 被拼接进 SQL",
			}}},
		}
	}
	render := func(f *db.DBFinding) string {
		t.Helper()
		out, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
			GeneratedAt: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
			Findings:    []*db.DBFinding{f},
		})
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		return documentXMLOf(t, out)
	}

	doc := render(base("影响：可读出用户表全部手机号\n边界：仅限当前数据库账号权限"))
	if !strings.Contains(doc, "分析补充（入库时固化，导出不再生成）") {
		t.Fatal("analysis label missing")
	}
	if !strings.Contains(doc, "影响：可读出用户表全部手机号") {
		t.Fatal("stored analysis body missing")
	}
	if !strings.Contains(doc, "边界：仅限当前数据库账号权限") {
		t.Fatal("second analysis line missing")
	}

	// 空分析：整节不出现，不能留一个空标题。
	if empty := render(base("")); strings.Contains(empty, "分析补充") {
		t.Fatal("empty analysis still rendered a section")
	}

	// 结构注入：标题/表格类内容在渲染前被过滤掉，报告章节不会被模型改写。
	injected := render(base("## 影响\n影响：正常一句话\n| a | b |"))
	if strings.Contains(injected, "## 影响") || strings.Contains(injected, "| a | b |") {
		t.Fatal("analysis let structural markdown into the document")
	}
	if !strings.Contains(injected, "影响：正常一句话") {
		t.Fatal("sanitize dropped the legitimate sentence")
	}
}
