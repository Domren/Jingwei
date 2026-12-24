package report

import (
	"strings"
	"testing"

	"github.com/Domren/jingwei/db"
)

// 2026-12-01 云端 72 条真实发现的分类基线：5 个 OWASP 主题 / 12 类 CWE，
// 72/72 命中。这里用代表性条目钉住，防止词表改动引入回归。
func TestClassifyFindingRealWorld(t *testing.T) {
	cases := []struct {
		class, name string
		owasp       string
		cwe         string
		cause       string
	}{
		{"访问控制绕过/垂直越权（模块级鉴权）", "访问控制绕过/垂直越权",
			"A01:2021 失效的访问控制", "CWE-639 越权访问", "路径规范化差异绕过模块鉴权前缀"},
		{"越权IDOR/水平越权", "业务单据 getDetail 族横向越权",
			"A01:2021 失效的访问控制", "CWE-639 越权访问", "服务端缺失对象归属/租户隔离校验"},
		{"Stored XSS", "结算明细 confirmContractNo 存储型 XSS",
			"A03:2021 注入", "CWE-79 跨站脚本", "用户输入未编码写入HTML上下文"},
		{"SQL注入", "8088 /base/database_upgrade db_name 布尔盲注",
			"A03:2021 注入", "CWE-89 SQL注入", "参数直接拼接进SQL查询"},
		{"CSRF", "全站写操作缺失 CSRF 防护",
			"A01:2021 失效的访问控制", "CWE-352 CSRF", "写操作缺少CSRF令牌/Origin校验"},
		{"会话固定", "登录成功后不轮换 JSESSIONID",
			"A07:2021 身份鉴别失败", "CWE-384 会话固定", "认证后未轮换会话标识"},
		{"敏感信息未脱敏 / 敏感信息泄露", "敏感字段未按去标识化策略返回",
			"A01:2021 失效的访问控制", "CWE-200 信息暴露", "敏感字段未按去标识化策略返回"},
		{"HTTP 明文传输 / 敏感信息明文提交", "登录页与登录提交全程走 HTTP 明文",
			"A01:2021 失效的访问控制", "CWE-200 信息暴露", "敏感数据经明文HTTP传输"},
		{"Django DEBUG 模式未关闭", "回显完整 URLconf 路由清单",
			"A05:2021 安全配置错误", "CWE-209 错误信息泄露", "调试模式未关闭导致堆栈回显"},
		{"业务逻辑/金额数值篡改", "用工费用单价服务端缺少数值合理性校验",
			"A04:2021 不安全设计", "CWE-20 输入验证不充分", "服务端缺失业务数值合理性校验"},
	}
	for _, tc := range cases {
		got := ClassifyFinding(tc.class, tc.name)
		if got.OWASP != tc.owasp || got.CWE != tc.cwe || got.Cause != tc.cause {
			t.Fatalf("ClassifyFinding(%q,%q) = %+v，期望 %s / %s / %s",
				tc.class, tc.name, got, tc.owasp, tc.cwe, tc.cause)
		}
	}
}

// 兜底不能返回空：报告开头的表不允许有空洞。
func TestClassifyFindingFallback(t *testing.T) {
	got := ClassifyFinding("", "")
	if got.OWASP == "" || got.CWE == "" || got.Cause == "" {
		t.Fatalf("空输入也必须给出兜底分类，实得 %+v", got)
	}
}

// 未归类必须可识别，不能伪装成正常分类。
func TestClassifyFindingUnclassifiedMarked(t *testing.T) {
	got := ClassifyFinding("完全未知的漏洞类别", "findings with no known keyword")
	if !strings.Contains(got.Cause, "未归类") {
		t.Fatalf("未知类别应标注未归类，实得 %+v", got)
	}
}

// CVE 只从文本保守提取，不猜测、不编造；状态只降级不升级。
func TestCollectCVEChecks(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "jQuery 1.11.3", Summary: "落在 CVE-2020-11022 影响区间，但无可控 sink，未证实可利用"},
		{ID: 2, Name: "Shiro 绕过", Summary: "CVE-2020-1957 全部无效，未成立"},
		{ID: 3, Name: "注入", Summary: "确认漏洞 CVE-2024-12345 可利用"},
		{ID: 4, Name: "无编号", Summary: "自研业务逻辑漏洞"},
	}
	checks := CollectCVEChecks(fs)
	if len(checks) != 3 {
		t.Fatalf("应提取 3 个真实 CVE，实得 %d：%+v", len(checks), checks)
	}
	status := map[string]string{}
	for _, c := range checks {
		status[c.ID] = c.Status
	}
	if status["CVE-2020-11022"] != "fingerprint_only" {
		t.Fatalf("版本命中应为 fingerprint_only，实得 %s", status["CVE-2020-11022"])
	}
	if status["CVE-2020-1957"] != "disproved" {
		t.Fatalf("已排除应为 disproved，实得 %s", status["CVE-2020-1957"])
	}
	if status["CVE-2024-12345"] != "confirmed" {
		t.Fatalf("明确确认应为 confirmed，实得 %s", status["CVE-2024-12345"])
	}
}

// 汇总表的列数必须一致，否则 DOCX/HTML 表格会渲染失败。
func TestTaxonomyTableRowsShape(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, VulnClass: "Stored XSS", Name: "存储型 XSS", Severity: "high",
			EvidenceVersion: 2, ReportEvidenceVersion: 2},
		{ID: 2, VulnClass: "越权IDOR", Name: "越权读取", Severity: "medium",
			EvidenceVersion: 3, ReportEvidenceVersion: -1}, // 报告从未生成
	}
	main, cve := taxonomyTableRows(fs)
	if len(main) == 0 || len(cve) == 0 {
		t.Fatal("汇总表不应为空")
	}
	foundMissing := false
	for _, row := range main {
		if strings.Contains(row[5], "待生成1") {
			foundMissing = true
		}
	}
	if !foundMissing {
		t.Fatalf("ReportEvidenceVersion=-1 必须在报告完整性列标出待生成，实得 %v", main)
	}
	for _, row := range main {
		if len(row) != 7 {
			t.Fatalf("主表每行应 7 列，实得 %d：%v", len(row), row)
		}
	}
	for _, row := range cve {
		if len(row) != 4 {
			t.Fatalf("CVE 表每行应 4 列（编号/CVSS/结论/依据），实得 %d：%v", len(row), row)
		}
	}
}

func cvssPtr(v float64) *float64 { return &v }

// 2026-12-01 云端 #59 的真实错法：nginx 的发现里引用了 jQuery 的版本号，
// 于是 CVE-2020-11022 被当成这条发现复现的漏洞写进报告。模板事实优先后，
// 只有真正命中模板的编号才算数，文本顺带提到的必须降级。
func TestCollectCVEChecksTemplateFirst(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 59, Name: "Nginx 版本信息泄露", Status: "pending",
			Summary: "响应头暴露 nginx/1.18.0；另有 jQuery 1.11.3 落在 CVE-2020-11022 影响区间"},
		{ID: 60, Name: "Shiro 反序列化 RCE", Status: "confirmed"},
	}
	metas := map[int64][]db.FindingPOCMeta{
		60: {{
			FindingID: 60, TemplateID: "http/cves/2016/CVE-2016-4437.yaml",
			Name: "Apache Shiro <= 1.2.4 RCE", CVEs: []string{"CVE-2016-4437"}, CVSS: cvssPtr(9.8),
		}},
	}
	checks := CollectCVEChecksWithMeta(fs, metas)
	byID := map[string]CVECheck{}
	for _, c := range checks {
		byID[c.ID] = c
	}

	shiro, ok := byID["CVE-2016-4437"]
	if !ok {
		t.Fatalf("模板命中的编号必须出现，实得 %+v", checks)
	}
	if shiro.Status != CVEStatusConfirmed {
		t.Fatalf("finding 已 confirmed，模板编号应为 confirmed，实得 %s", shiro.Status)
	}
	if shiro.CVSS != "9.8" {
		t.Fatalf("应带上模板自带 CVSS，实得 %q", shiro.CVSS)
	}
	if !strings.Contains(shiro.Basis, "CVE-2016-4437.yaml") {
		t.Fatalf("依据要能追溯到具体模板，实得 %q", shiro.Basis)
	}

	jq, ok := byID["CVE-2020-11022"]
	if !ok {
		t.Fatalf("文本提及的编号仍应列出（供人工核查），实得 %+v", checks)
	}
	if jq.Status != CVEStatusFingerprint {
		t.Fatalf("无模板支撑的文本提及只能是 fingerprint_only，实得 %s", jq.Status)
	}
	if !strings.Contains(jq.Basis, "仅证据文本提及") {
		t.Fatalf("依据必须写明只是文本提及，实得 %q", jq.Basis)
	}
}

// 模板命中只说明检测逻辑认这个洞，人工没处置过就不能写成「已确认」。
func TestCollectCVEChecksTemplateHitNotConfirmed(t *testing.T) {
	fs := []*db.DBFinding{{ID: 7, Name: "Log4Shell", Status: "pending"}}
	metas := map[int64][]db.FindingPOCMeta{
		7: {{FindingID: 7, TemplateID: "http/cves/2021/CVE-2021-44228.yaml",
			CVEs: []string{"CVE-2021-44228"}, CVSS: cvssPtr(10)}},
	}
	checks := CollectCVEChecksWithMeta(fs, metas)
	if len(checks) != 1 || checks[0].Status != CVEStatusTemplateHit {
		t.Fatalf("未处置的模板命中应为 template_hit，实得 %+v", checks)
	}
}

// 误报与证据冲突时取最保守结论：排除一旦成立，后续的确认不翻案。
func TestCollectCVEChecksExclusionWins(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "Shiro 绕过", Summary: "CVE-2020-1957 全部无效，未成立", Status: "false_positive"},
		{ID: 2, Name: "Shiro 利用", Summary: "确认可利用", Status: "confirmed"},
	}
	metas := map[int64][]db.FindingPOCMeta{
		1: {{FindingID: 1, TemplateID: "http/cves/2020/CVE-2020-1957.yaml", CVEs: []string{"CVE-2020-1957"}}},
		2: {{FindingID: 2, TemplateID: "http/cves/2020/CVE-2020-1957.yaml", CVEs: []string{"CVE-2020-1957"}}},
	}
	checks := CollectCVEChecksWithMeta(fs, metas)
	if len(checks) != 1 {
		t.Fatalf("同一编号应合并成一行，实得 %d 行：%+v", len(checks), checks)
	}
	if checks[0].Status != CVEStatusDisproved {
		t.Fatalf("排除结论应一票否决，实得 %s", checks[0].Status)
	}
	if !strings.Contains(checks[0].Basis, "共 2 条发现命中") {
		t.Fatalf("合并后应交代命中条数，实得 %q", checks[0].Basis)
	}
}
