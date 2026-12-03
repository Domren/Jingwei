package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

func TestReportDocxFilename(t *testing.T) {
	at := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		want string
	}{
		{"XX 银行", "20261203-XX 银行-渗透测试报告.docx"},
		{"XX 银行渗透测试报告", "20261203-XX 银行-渗透测试报告.docx"},
		{"客户A/报告:2026", "20261203-客户A_报告_2026-渗透测试报告.docx"},
		{"  ", "20261203-未命名企业-渗透测试报告.docx"},
	}
	for _, c := range cases {
		rep := &db.VulnReport{ID: 7, Name: c.name}
		if got := reportDocxFilename(rep, at, 1); got != c.want {
			t.Errorf("reportDocxFilename(%q) = %q, want %q", c.name, got, c.want)
		}
	}
	rep := &db.VulnReport{ID: 7, Name: "XX 银行"}
	if got := reportDocxFilename(rep, at, 2); got != "20261203-XX 银行2-渗透测试报告.docx" {
		t.Errorf("seq name = %q", got)
	}
	got := contentDisposition("20261203-XX 银行-渗透测试报告.docx", "report.docx")
	if !strings.Contains(got, `filename="report.docx"`) || !strings.Contains(got, "filename*=UTF-8''") {
		t.Errorf("contentDisposition = %q, want ASCII fallback + RFC 5987 name", got)
	}
}
