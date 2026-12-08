package report

import (
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// D6：内置模板是二进制里的唯一可靠来源，必须自带全部强制锚点。
//
// 这条测试比「渲染后无残留」更靠前：锚点缺失时 RenderTemplateDOCX 会认为
// 「这就是内置模板，不用校验」而直接放行，于是线上报告里留着 XX漏洞 也没人
// 发现。模板一换，这里先炸。
func TestEmbeddedTemplateCarriesAllAnchors(t *testing.T) {
	if missing := MissingTemplatePlaceholders(DefaultTemplateDOCX); len(missing) > 0 {
		t.Fatalf("内置模板缺少强制锚点：%v", missing)
	}
	out, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
		GeneratedAt: time.Date(2026, 12, 8, 0, 0, 0, 0, time.FixedZone("CST", 8*3600)),
		Findings: []*db.DBFinding{{
			ID: 1, Name: "SQL 注入", Severity: "high", Summary: "参数 id 可注入",
			EvidenceVerdict: "verified",
			Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
				Request:  "GET /a?id=1 HTTP/1.1\nHost: x.com",
				Response: "HTTP/1.1 200 OK\n\nok", Proves: "回显差异",
			}}},
		}},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if hasPlaceholderResidue(out) {
		t.Fatal("内置模板渲染后仍残留占位")
	}
}
