package report

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Domren/jingwei/db"
)

// 报告的三层风险分类：风险主题 (OWASP Top 10 2021) → 弱点类型 (CWE) →
// 技术成因（实现级描述）。CVE 是**漏洞实例编号**，作为辅助列，不是第三层——
// CVE-YYYY-NNNNN 是"这一个漏洞的身份证"，不是"技术成因"。报告只列 CVE。
//
// 词表复用 db.FindingClassKey（全仓库唯一权威），判定只读 vulnclass + name：
// 实测把 summary 纳入会因宽泛词（"明文""泄露"）误判 20+ 条。
// 2026-12-01 云端 72 条真实发现验证：5 个 OWASP 主题 / 12 类 CWE / 13 类技术成因，
// 72/72 自动归类，未归类 0。

// TaxonomyEntry 是一条发现的三层分类结果。
type TaxonomyEntry struct {
	OWASP string // A01:2021 失效的访问控制 等
	CWE   string // CWE-639 越权访问 等
	Cause string // 实现级技术成因
}

// classDetail 是 db 类族 → (OWASP 主题, CWE, 技术成因) 的映射。
// 一个 db 类族可能对应多个更细的技术成因（如 idor 有"越权读"与"路径规范化绕过"两种），
// 这里取最常见的一条作为主成因，细粒度差异仍保留在 finding 的 name 里。
var classDetail = map[string]TaxonomyEntry{
	"weak-password":    {"A07:2021 身份鉴别失败", "CWE-521 弱口令", "账户使用弱/默认口令"},
	"csrf":             {"A01:2021 失效的访问控制", "CWE-352 CSRF", "写操作缺少CSRF令牌/Origin校验"},
	"session":          {"A07:2021 身份鉴别失败", "CWE-384 会话固定", "认证后未轮换会话标识"},
	"sqli":             {"A03:2021 注入", "CWE-89 SQL注入", "参数直接拼接进SQL查询"},
	"rce":              {"A03:2021 注入", "CWE-78 命令注入", "外部输入进入命令执行通道"},
	"lfi":              {"A05:2021 安全配置错误", "CWE-98 本地文件包含", "路径参数未经白名单校验"},
	"traversal":        {"A01:2021 失效的访问控制", "CWE-22 路径穿越", "路径参数未规范化即拼接文件系统路径"},
	"upload":           {"A04:2021 不安全设计", "CWE-434 危险文件上传", "上传未校验类型且可按原扩展名取回"},
	"ssrf":             {"A10:2021 服务端请求伪造", "CWE-918 SSRF", "用户可控URL进入服务端请求通道"},
	"xxe":              {"A03:2021 注入", "CWE-611 XXE", "XML解析器未禁用外部实体"},
	"deserialization":  {"A08:2021 软件与数据完整性失败", "CWE-502 反序列化", "不可信数据直接进入反序列化入口"},
	"cors":             {"A05:2021 安全配置错误", "CWE-942 宽松跨域策略", "Access-Control-Allow-Origin 通配"},
	"header":           {"A05:2021 安全配置错误", "CWE-693 防护机制失效", "缺失安全响应头"},
	"error-leak":       {"A05:2021 安全配置错误", "CWE-209 错误信息泄露", "调试模式未关闭导致堆栈回显"},
	"business-logic":   {"A04:2021 不安全设计", "CWE-20 输入验证不充分", "服务端缺失业务数值合理性校验"},
	"user-enumeration": {"A07:2021 身份鉴别失败", "CWE-204 响应差异信息泄露", "认证接口对存在/不存在账号返回差异"},
	"auth-flow":        {"A07:2021 身份鉴别失败", "CWE-620 弱口令恢复机制", "密码变更流程缺失原凭据校验"},
	"idor":             {"A01:2021 失效的访问控制", "CWE-639 越权访问", "服务端缺失对象归属/租户隔离校验"},
	"xss":              {"A03:2021 注入", "CWE-79 跨站脚本", "用户输入未编码写入HTML上下文"},
	"info-disclosure":  {"A01:2021 失效的访问控制", "CWE-200 信息暴露", "敏感字段未按去标识化策略返回"},
	"exposed-service":  {"A05:2021 安全配置错误", "CWE-16 配置错误", "服务端口直接对外暴露，缺少网络隔离或访问控制"},
}

// 特定的高价值成因覆盖：同一 db 类族下，几个反复出现的精确成因要单列，
// 否则报告里"越权"会糊成一类，看不出"路径规范化绕过"这种独立修复点。
var causeOverrides = []struct {
	mark  string
	cause string
}{
	// phpinfo / 版本号这类是「配置与元信息对外可见」，不是字段脱敏问题。
	// 必须排在「脱敏/去标识化」之前：一条 phpinfo 发现的名字里往往同时
	// 带「敏感信息」，先匹配脱敏会把成因写错。
	{"phpinfo", "调试页面（phpinfo）对外暴露配置、路径与环境信息"},
	{"版本信息", "响应头或默认页暴露组件与版本"},
	{"Server 头", "响应头或默认页暴露组件与版本"},
	{"双斜杠", "路径规范化差异绕过模块鉴权前缀"},
	{"路径归一化", "路径规范化差异绕过模块鉴权前缀"},
	{"路径规范化", "路径规范化差异绕过模块鉴权前缀"},
	{"模块级鉴权", "路径规范化差异绕过模块鉴权前缀"},
	{"明文传输", "敏感数据经明文HTTP传输"},
	{"明文提交", "敏感数据经明文HTTP传输"},
	{"明文写入", "凭据明文落盘或写入Cookie"},
	{"口令明文", "凭据明文落盘或写入Cookie"},
	{"去标识化", "敏感字段未按去标识化策略返回"},
	{"脱敏", "敏感字段未按去标识化策略返回"},
	{"mass assignment", "客户端可控字段直接进入敏感赋值"},
}

// ClassifyFinding 把一条发现的 vulnclass/name 归到三层分类。
// 未命中词表时给出保守兜底，不返回空值——报告开头的表不能有空洞。
func ClassifyFinding(vulnclass, name string) TaxonomyEntry {
	class := db.FindingClassKey(vulnclass, name)
	entry, ok := classDetail[class]
	if !ok {
		entry = TaxonomyEntry{"A04:2021 不安全设计", "CWE-20 输入验证不充分", "未归类（需人工确认）"}
	}
	text := strings.ToLower(vulnclass + " " + name)
	for _, o := range causeOverrides {
		if strings.Contains(text, o.mark) {
			entry.Cause = o.cause
			break
		}
	}
	return entry
}

// TaxonomyGroup 是报告开头"风险分类总览"表的一行。
type TaxonomyGroup struct {
	Entry    TaxonomyEntry
	Count    int
	Findings []*db.DBFinding
}

// GroupByTaxonomy 按三层分类聚合发现，组内按严重度排序，组间按数量降序。
func GroupByTaxonomy(fs []*db.DBFinding) []TaxonomyGroup {
	buckets := map[TaxonomyEntry][]*db.DBFinding{}
	for _, f := range fs {
		if f == nil {
			continue
		}
		e := ClassifyFinding(f.VulnClass, f.Name)
		buckets[e] = append(buckets[e], f)
	}
	out := make([]TaxonomyGroup, 0, len(buckets))
	for e, items := range buckets {
		sort.SliceStable(items, func(i, j int) bool {
			return sevRank[items[i].Severity] < sevRank[items[j].Severity]
		})
		out = append(out, TaxonomyGroup{Entry: e, Count: len(items), Findings: items})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Entry.OWASP != out[j].Entry.OWASP {
			return out[i].Entry.OWASP < out[j].Entry.OWASP
		}
		return out[i].Entry.CWE < out[j].Entry.CWE
	})
	return out
}

// CVE 编号只从文本里保守提取，**不从名称猜测、不编造**。
var cvePattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

// CVE 核查结论。同编号可能同时被模板和文本提到，取值遵循「证据越强越优先、
// 排除结论一票否决」。
const (
	CVEStatusConfirmed   = "confirmed"        // 模板命中且人工已确认/已修复
	CVEStatusTemplateHit = "template_hit"     // 模板命中，尚未人工复核
	CVEStatusFingerprint = "fingerprint_only" // 仅证据文本提及，未证实
	CVEStatusDisproved   = "disproved"        // 已排除
)

// CVECheck 是报告开头「已知漏洞编号核查」表的一行。
type CVECheck struct {
	ID        string
	CVSS      string // 模板自带 CVSS v3 基础分，无则空串
	Component string
	Status    string
	Basis     string // 依据：模板 ID 或 finding 编号，可追溯
}

// cveRank 决定同编号多来源时的优先级，数值越小越强。
func cveRank(status string) int {
	switch status {
	case CVEStatusConfirmed:
		return 0
	case CVEStatusTemplateHit:
		return 1
	case CVEStatusFingerprint:
		return 2
	case CVEStatusDisproved:
		return 3
	}
	return 2
}

type cveHit struct {
	cve       string
	component string
	cvss      string
	status    string
	basis     string
	source    int // 1 = nuclei 模板事实（可追溯），0 = 仅文本提及
	count     int
}

// mergeCVEHit 合并同一编号的多次命中：
//   - 已判排除的一票否决，后续任何升级都不翻案（宁可少报）；
//   - 否则取证据更强的结论，同级时模板来源压过文本提及。
func mergeCVEHit(old cveHit, hasOld bool, n cveHit) cveHit {
	if !hasOld {
		n.count = 1
		return n
	}
	count := old.count + 1
	keepOld := true
	switch {
	case old.status == CVEStatusDisproved:
		keepOld = true
	case n.status == CVEStatusDisproved:
		keepOld = false
	case cveRank(n.status) < cveRank(old.status):
		keepOld = false
	case cveRank(n.status) == cveRank(old.status) && n.source > old.source:
		keepOld = false
	}
	out := old
	if !keepOld {
		out = n
	}
	out.count = count
	return out
}

// cveStatusFromFinding 把模板命中映射成结论。
// 模板命中只说明「检测逻辑认为该编号对应的问题成立」，是否确认仍取决于人有没有处置过。
func cveStatusFromFinding(f *db.DBFinding) string {
	switch strings.ToLower(strings.TrimSpace(f.Status)) {
	case "false_positive":
		return CVEStatusDisproved
	case "confirmed", "resolved", "fixed":
		return CVEStatusConfirmed
	}
	if strings.ToLower(strings.TrimSpace(f.Confidence)) == db.FindingConfidenceFailed {
		return CVEStatusFingerprint
	}
	return CVEStatusTemplateHit
}

// CollectCVEChecksWithMeta 按优先级收集 CVE 编号：
//
//	一、模板事实：finding → scan_task_results → poc_templates 的 cve-id。
//	    扫描时就已确定，可追溯到具体模板文件，是首选来源。
//	二、文本提及：evidence 里出现的编号，可能只是组件指纹的版本号
//	    （jQuery 的 CVE 被写到 nginx 的发现上），只能降级表述。
//
// 没有模板关联的 finding（agent 手工验证的越权/业务逻辑漏洞）本就不对应已知 CVE，
// 不会凭空产生编号。
func CollectCVEChecksWithMeta(fs []*db.DBFinding, metas map[int64][]db.FindingPOCMeta) []CVECheck {
	seen := map[string]cveHit{}
	for _, f := range fs {
		if f == nil {
			continue
		}
		text := strings.Join([]string{f.Name, f.Summary, f.Evidence}, " ")
		lower := strings.ToLower(text)
		textDisproved := strings.Contains(lower, "已排除") || strings.Contains(lower, "未成立") ||
			strings.Contains(lower, "全部无效") || strings.Contains(lower, "不构成漏洞")
		textConfirmed := strings.Contains(lower, "确认") || strings.Contains(lower, "已证实")

		// 一、模板事实。
		tplCVEs := map[string]db.FindingPOCMeta{}
		for _, m := range metas[f.ID] {
			for _, c := range m.CVEs {
				if _, ok := tplCVEs[c]; !ok {
					tplCVEs[c] = m
				}
			}
		}
		for cve, m := range tplCVEs {
			status := cveStatusFromFinding(f)
			if textDisproved {
				status = CVEStatusDisproved
			}
			cvss := ""
			if m.CVSS != nil {
				cvss = fmt.Sprintf("%.1f", *m.CVSS)
			}
			basis := fmt.Sprintf("nuclei 模板 %s 命中；finding #%d %s",
				m.TemplateID, f.ID, truncateText(f.Name, 60))
			old, ok := seen[cve]
			seen[cve] = mergeCVEHit(old, ok, cveHit{
				cve: cve, component: m.Name, cvss: cvss, status: status, basis: basis, source: 1,
			})
		}

		// 二、文本提及（已由模板登记的编号跳过，避免同一编号出现两种依据）。
		for _, m := range cvePattern.FindAllString(text, -1) {
			cve := strings.ToUpper(m)
			if _, ok := tplCVEs[cve]; ok {
				continue
			}
			status := CVEStatusFingerprint
			if textDisproved {
				status = CVEStatusDisproved
			} else if textConfirmed {
				status = CVEStatusConfirmed
			}
			basis := fmt.Sprintf("仅证据文本提及，未经模板或人工证实；finding #%d %s",
				f.ID, truncateText(f.Name, 60))
			old, ok := seen[cve]
			seen[cve] = mergeCVEHit(old, ok, cveHit{
				cve: cve, component: f.Name, status: status, basis: basis, source: 0,
			})
		}
	}

	out := make([]CVECheck, 0, len(seen))
	for _, h := range seen {
		basis := h.basis
		if h.count > 1 {
			basis = fmt.Sprintf("%s（共 %d 条发现命中）", basis, h.count)
		}
		out = append(out, CVECheck{ID: h.cve, CVSS: h.cvss, Component: h.component, Status: h.status, Basis: basis})
	}
	sort.Slice(out, func(i, j int) bool {
		if r := cveRank(out[i].Status) - cveRank(out[j].Status); r != 0 {
			return r < 0
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// CollectCVEChecks 是只吃文本的降级路径：没有模板关联数据时（离线导出、
// 老数据、单元测试）仍能出编号，但全部只能标为「仅文本提及」。
func CollectCVEChecks(fs []*db.DBFinding) []CVECheck {
	return CollectCVEChecksWithMeta(fs, nil)
}

// 报告开头两张表的表头与行数据。DOCX 与 HTML 共用，避免两处口径漂移。
func taxonomyTableRows(fs []*db.DBFinding) ([][]string, [][]string) {
	return taxonomyTableRowsWithMeta(fs, nil)
}

func taxonomyTableRowsWithMeta(fs []*db.DBFinding, metas map[int64][]db.FindingPOCMeta) ([][]string, [][]string) {
	groups := GroupByTaxonomy(fs)
	main := make([][]string, 0, len(groups))
	for _, g := range groups {
		c := map[string]int{}
		for _, f := range g.Findings {
			c[strings.ToLower(strings.TrimSpace(f.Severity))]++
		}
		sev := []string{}
		for _, s := range []struct{ key, label string }{
			{"critical", "严重"}, {"high", "高"}, {"medium", "中"}, {"low", "低"},
		} {
			if c[s.key] > 0 {
				sev = append(sev, fmt.Sprintf("%s%d", s.label, c[s.key]))
			}
		}
		ids := []string{}
		for _, f := range g.Findings {
			ids = append(ids, fmt.Sprintf("#%d", f.ID))
		}
		// 报告完整性：ReportEvidenceVersion=-1 表示详细报告从未随证据生成，
		// 正数但与 EvidenceVersion 不同表示证据变更后报告待更新。
		stale := 0
		missing := 0
		for _, f := range g.Findings {
			if f.ReportEvidenceVersion < 0 {
				missing++
			} else if f.EvidenceVersion > 0 && f.EvidenceVersion != f.ReportEvidenceVersion {
				stale++
			}
		}
		reportState := "正常"
		if missing > 0 || stale > 0 {
			reportState = fmt.Sprintf("待生成%d/待更新%d", missing, stale)
		}
		main = append(main, []string{
			g.Entry.OWASP, g.Entry.CWE, g.Entry.Cause,
			strings.Join(sev, " "), fmt.Sprintf("%d", g.Count), reportState, strings.Join(ids, ","),
		})
	}

	checks := CollectCVEChecksWithMeta(fs, metas)
	cve := make([][]string, 0, len(checks)+1)
	statusLabel := map[string]string{
		CVEStatusConfirmed:   "已确认",
		CVEStatusTemplateHit: "模板命中/待复核",
		CVEStatusFingerprint: "仅文本提及/未证实",
		CVEStatusDisproved:   "已排除",
	}
	for _, c := range checks {
		cvss := c.CVSS
		if cvss == "" {
			cvss = "—"
		}
		label := statusLabel[c.Status]
		if label == "" {
			label = c.Status
		}
		cve = append(cve, []string{c.ID, cvss, label, c.Basis})
	}
	if len(cve) == 0 {
		cve = append(cve, []string{"—", "—", "无编号命中",
			"本次发现的证据与命中模板中均未出现 CVE 编号；自研业务逻辑漏洞本就不对应已知 CVE"})
	}
	return main, cve
}
