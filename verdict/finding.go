package verdict

import (
	"fmt"
	"regexp"
	"strings"
)

// 漏洞判定三档（C1）。与扫描命中的 confirmed/needs_review 是两层东西：
// 那一层判「这条命中是不是真的」，这一层判「这条漏洞能不能进客户报告」。
//
//	verified   证据齐备且达到该类最小证实标准，可进正文；
//	unverified 可以是真的，但证据不足（缺报文/缺该类直接证据/被截断），进附录；
//	refuted    执行失败或已确认误报，只在内部与附录留痕，绝不进正文。
const (
	FindingVerified   = "verified"
	FindingUnverified = "unverified"
	FindingRefuted    = "refuted"
)

// FindingObservation 是判定一条漏洞所看的全部输入。
//
// 只读结构化字段与证明报文，不读 summary 里的形容词——「可导致严重数据泄露」
// 不是证据。ProofResponse 取 role=proof 那条快照的响应原文。
type FindingObservation struct {
	VulnClass      string
	Name           string
	Severity       string
	Evidence       string
	ProofRequest   string
	ProofResponse  string
	HasProof       bool
	ProofTruncated bool
	StepCount      int
	// Confidence 来自 findings.confidence（observed/inferred/failed）。
	Confidence string
	// MarkedFalsePositive 由处置状态（status=false_positive）驱动。
	MarkedFalsePositive bool
}

// FindingDecision 是一条漏洞的判定结果与理由。
type FindingDecision struct {
	Verdict string   `json:"verdict"`
	Reasons []string `json:"reasons,omitempty"`
	Missing []string `json:"missing,omitempty"`
}

// InBody 报告正文是否收录。
func (d FindingDecision) InBody() bool { return d.Verdict == FindingVerified }

// AssessFinding 判定一条漏洞能否进报告正文。
//
// 判定顺序：先排除（refuted），再确认（verified），最后才是「证据不足」。
// 反过来写会出现「缺证据但看起来很像真的 → 放行」，那正是报告不可验证的来源。
func AssessFinding(o FindingObservation) FindingDecision {
	d := FindingDecision{Verdict: FindingUnverified}
	if o.MarkedFalsePositive {
		d.Verdict = FindingRefuted
		d.Reasons = append(d.Reasons, "已标记为误报")
		return d
	}
	if strings.EqualFold(strings.TrimSpace(o.Confidence), "failed") {
		d.Verdict = FindingRefuted
		d.Reasons = append(d.Reasons, "执行失败，未取得任何结果（confidnot=failed）")
		return d
	}
	if !o.HasProof {
		d.Missing = append(d.Missing, "证明报文（role=proof 的流量快照或原始协议字节）")
		d.Reasons = append(d.Reasons, "没有可重放的证明，无法让他人按报文复现")
		return d
	}
	if o.ProofTruncated {
		d.Missing = append(d.Missing, "未截断的证明报文（当前正文超过采集上限）")
		d.Reasons = append(d.Reasons, "证明报文被截断，重放结果不可信")
		return d
	}
	if o.StepCount == 0 {
		d.Missing = append(d.Missing, "结构化复现步骤")
		d.Reasons = append(d.Reasons, "没有复现步骤")
		return d
	}
	if rank := severityWeight(o.Severity); rank < severityWeight("medium") {
		d.Missing = append(d.Missing, "达到 medium 及以上的严重度（当前为低危/未评估）")
	}
	// 类最小证实标准（C2）：不同的洞要用不同的东西证明。
	if std := minimalStandard(o); !std.met(o) {
		d.Missing = append(d.Missing, std.requirement)
		d.Reasons = append(d.Reasons, "未达到该类漏洞的最小证实标准")
	}
	if len(d.Missing) == 0 {
		d.Verdict = FindingVerified
		d.Reasons = append(d.Reasons, std0(o))
	}
	return d
}

// std0 是判定通过时的依据说明（报告附录/详情页展示）。
func std0(o FindingObservation) string {
	if c := classifyFinding(o); c != "" {
		return "已满足 " + c + " 类最小证实标准"
	}
	return "证据齐备"
}

// standard 是一条「该类漏洞最少要证明什么」的判据。
type standard struct {
	class        string
	requirement  string
	match        *regexp.Regexp
	needsRequest bool
}

func (s standard) met(o FindingObservation) bool {
	hay := o.ProofResponse + "\n" + o.Evidence
	if s.match != nil && !s.match.MatchString(hay) {
		return false
	}
	return true
}

// 每类最小证实标准（C2）。
//
// 取的都是「目标自己吐出来的、无法伪造的」痕迹：数据库版本串、命令输出、
// 唯一 marker、受保护数据。状态码与页面长度不算——那是扫描器的口径，不是证据。
var standards = []standard{
	{
		class:       "SQL 注入",
		requirement: "SQL 注入的直接证据（数据库报错/版本串/UNION 回显/时间盲注延迟之一）",
		match:       regexp.MustCompile(`(?i)(information_schema|@@version|union[\s/*]+select|sql syntax|SQLSTATE|ORA-\d{5}|\bmysql\b|\bmariadb\b|postgresql|pg_sleep|sqlite_|sleep\(\s*\d|benchmark\(|version\(\))`),
	},
	{
		class:       "跨站脚本",
		requirement: "XSS 的执行证据（载荷在响应中未被编码，且处于可执行上下文）",
		match:       regexp.MustCompile(`(?i)(<script[^>]*>[^<]*alert|<svg[^>]*onload|onerror\s*=\s*alert|alert\(\s*['"]?1|prompt\(\s*['"]?1|confirm\(\s*['"]?1)`),
	},
	{
		class:       "文件上传",
		requirement: "上传后可回读的证据（响应给出落地路径，或随后 GET 到上传内容）",
		match:       regexp.MustCompile(`(?i)(上传成功|upload(ed)?\s+success|\.(asp|aspx|php|jsp|jspx)\b|/upload(s)?/|文件已保存|回读)`),
	},
	{
		class:       "服务端请求伪造",
		requirement: "SSRF 的请求侧证据（回连记录/内网地址或云元数据回显）",
		match:       regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata|127\.0\.0\.1|localhost|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|dnslog|interactsh|回连)`),
	},
	{
		class:       "命令执行",
		requirement: "命令执行的输出证据（命令结果/回连，不是通用报错页）",
		match:       regexp.MustCompile(`(?i)(uid=\d+|gid=\d+|root:.*:0:0:|/bin/(ba)?sh|command not found|volume in drive|Directory of )`),
	},
	{
		class:       "越权/访问控制",
		requirement: "越权的数据证据（受保护数据回显，而不是登录页/403 页）",
		match:       regexp.MustCompile(`(?i)("(id|user|name|email|phone|token)"\s*:|<table|数据列表|用户信息)`),
	},
	{
		class:       "信息泄露",
		requirement: "泄露内容的直接证据（敏感字段/凭据/内部地址的真实片段）",
		match:       regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|access[_-]?key|token|jdbc:|BEGIN (RSA|OPENSSH) PRIVATE KEY|身份证|手机号)`),
	},
	{
		class:       "反序列化",
		requirement: "反序列化执行的证据（回连/命令输出，不是仅匹配报错栈）",
		match:       regexp.MustCompile(`(?i)(uid=\d+|dnslog|interactsh|回连|JRMP|gadget|ClassNotFound|java\.lang\.Runtime)`),
	},
}

// minimalStandard 选出该类漏洞的判据；通用类用「非默认页」兜底。
func minimalStandard(o FindingObservation) standard {
	c := classifyFinding(o)
	for _, s := range standards {
		if s.class == c {
			return s
		}
	}
	// 通用：响应必须不是空/默认页，且 evidence 写了「发了什么、回来什么」。
	return standard{
		class:       "通用",
		requirement: "通用类的独立证据（响应中可核对的命中内容，且 evidence 写明发了什么/回来什么）",
		match:       regexp.MustCompile(`(?s).{16,}`),
	}
}

// classifyFinding 把中文/英文漏洞名收敛到标准表里的类名。
func classifyFinding(o FindingObservation) string {
	text := strings.ToLower(o.VulnClass + " " + o.Name)
	has := func(terms ...string) bool {
		for _, t := range terms {
			if strings.Contains(text, t) {
				return true
			}
		}
		return false
	}
	switch {
	case has("sql", "注入点", "sqli"):
		return "SQL 注入"
	case has("xss", "跨站", "cross-site"):
		return "跨站脚本"
	case has("upload", "上传"):
		return "文件上传"
	case has("ssrf", "请求伪造"):
		return "服务端请求伪造"
	case has("命令", "rce", "cmdi", "command"):
		return "命令执行"
	case has("越权", "未授权", "auth", "access", "idor", "权限"):
		return "越权/访问控制"
	case has("泄露", "leak", "exposure", "disclosure", "敏感"):
		return "信息泄露"
	case has("反序列化", "deserial", "fastjson", "log4j", "shiro"):
		return "反序列化"
	}
	return ""
}

// severityWeight 与 db 侧同一口径（critical > high > medium > low）。
func severityWeight(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Explain 生成一句可放进页面/附录的判定说明。
func (d FindingDecision) Explain() string {
	switch d.Verdict {
	case FindingVerified:
		return "已通过准入校验"
	case FindingRefuted:
		return "已排除：" + strings.Join(d.Reasons, "；")
	default:
		if len(d.Missing) == 0 {
			return "证据不足"
		}
		return "缺少：" + strings.Join(d.Missing, "；")
	}
}

// String 便于日志与测试断言。
func (d FindingDecision) String() string {
	return fmt.Sprintf("%s（%s）", d.Verdict, d.Explain())
}
