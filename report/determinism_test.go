package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// D1 死约束：同一批输入渲染十次，字节必须完全一致。
//
// 两个变量最容易毁掉这条约束：zip 条目时间戳（用 zw.Create 会盖 time.Now）
// 和等级/时间都相同的多条发现的排序。夹具特意让两条发现同等级同时间，
// 逼排序走 ID 兜底。
func TestRenderTemplateDOCXIsDeterministic(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.FixedZone("CST", 8*3600))
	created := time.Date(2026, 12, 7, 9, 30, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{ID: 2, Name: "命令注入", VulnClass: "rce", Severity: "high", CreatedAt: created,
			Summary: "ping 参数可执行命令", EvidenceVerdict: "verified",
			Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
				Request:  "GET /ping?ip=127.0.0.1;id HTTP/1.1\nHost: x.com",
				Response: "HTTP/1.1 200 OK\n\nuid=0(root)", Proves: "回显 id 输出",
			}}}},
		{ID: 1, Name: "SQL 注入", VulnClass: "sqli", Severity: "high", CreatedAt: created,
			Summary: "参数 id 可注入", EvidenceVerdict: "verified",
			Reproduction: &db.Reproduction{ParamSources: []db.ParamSource{{
				Name: "id", Source: "js", JSFile: "https://x.com/app.js", Snippet: "params.id",
			}}, Steps: []db.ReproStep{{
				Request:  "GET /a?id=1' HTTP/1.1\nHost: x.com",
				Response: "HTTP/1.1 500 Internal Server Error\n\nSQL syntax error", Proves: "报错回显",
			}}}},
	}
	in := TemplateDOCXInput{ReportName: "确定性报告", GeneratedAt: at, Findings: fs}
	var want string
	for i := 0; i < 10; i++ {
		in.Findings = append([]*db.DBFinding(nil), fs...)
		out, err := RenderTemplateDOCX(DefaultTemplateDOCX, in)
		if err != nil {
			t.Fatalf("render #%d: %v", i+1, err)
		}
		sum := sha256.Sum256(out)
		got := hex.EncodeToString(sum[:])
		if i == 0 {
			want = got
			continue
		}
		if got != want {
			t.Fatalf("render #%d sha=%s, want %s（同一输入必须同一字节）", i+1, got, want)
		}
	}
}

// 报告日期一旦定死，模板里的日期占位就必须跟着定死——不能退回 time.Now。
func TestGeneratedAtDrivesReportDate(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("CST", 8*3600))
	out, err := RenderTemplateDOCX(DefaultTemplateDOCX, TemplateDOCXInput{
		GeneratedAt: at,
		Findings: []*db.DBFinding{{
			ID: 1, Name: "SQL 注入", Severity: "high", EvidenceVerdict: "verified",
			Reproduction: &db.Reproduction{Steps: []db.ReproStep{{
				Request: "GET /a HTTP/1.1\nHost: x.com", Response: "HTTP/1.1 200 OK",
			}}},
		}},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	doc := documentXMLOf(t, out)
	if !strings.Contains(doc, "2026年01月02日") {
		t.Fatal("report date is not derived from GeneratedAt")
	}
}
