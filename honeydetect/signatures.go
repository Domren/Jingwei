package honeydetect

import "regexp"

// 扩充签名集：覆盖 detect.go 内置签名之外的蜜罐产品。
//
// 来源与口径：
//   - UnaPibaGeek/honeypots-detection（MIT）的 17 个 nuclei 模板中**被动可用**的部分。
//     该库绝大多数判据依赖主动发畸形包（发错误 SSH 版本号、发 QUIT、看错误应答），
//     被动场景拿不到，这里只收不依赖探测的响应特征。
//   - 公开可查的蜜罐产品自述特征（HFish、T-Pot、OpenCanary、Conpot 等）。
//
// 权重原则：产品名/自述标记这类「真实服务不可能出现」的给高权重；
// 真实服务也可能产生的特征（Siemens、aiohttp、ES 报错）只给低权重，
// 必须与其他维度组合才可能定性，避免把真实设备误判成蜜罐。

var extraSigs = []signature{
	// ── HFish（国内部署最广的企业级蜜罐）──────────────────────────────
	{id: "hfish-banner", source: "banner", severity: "high", weight: 0.7,
		pattern: regexp.MustCompile(`(?i)\bhfish\b`),
		detail:  "Banner 含 HFish 蜜罐标记"},
	{id: "hfish-header", source: "header", severity: "high", weight: 0.7,
		pattern: regexp.MustCompile(`(?i)(?:server|x-powered-by|x-hfish)\s*:\s*[^\r\n]*hfish`),
		detail:  "HTTP 响应头暴露 HFish 蜜罐"},
	{id: "hfish-body", source: "body", severity: "high", weight: 0.6,
		pattern: regexp.MustCompile(`(?i)hfish|/hfish/`),
		detail:  "响应内容含 HFish 蜜罐标记"},

	// ── T-Pot（多蜜罐集成平台）────────────────────────────────────────
	{id: "tpot-body", source: "body", severity: "high", weight: 0.6,
		pattern: regexp.MustCompile(`(?i)\bt-?pot\b|honeytrap`),
		detail:  "响应内容含 T-Pot / Honeytrap 蜜罐标记"},

	// ── OpenCanary（补充 detect.go 未覆盖的协议）──────────────────────
	{id: "opencanary-banner", source: "banner", severity: "high", weight: 0.7,
		pattern: regexp.MustCompile(`(?i)opencanary`),
		detail:  "Banner 含 OpenCanary 蜜罐标记"},
	{id: "opencanary-body", source: "body", severity: "medium", weight: 0.5,
		pattern: regexp.MustCompile(`(?i)opencanary`),
		detail:  "响应内容含 OpenCanary 蜜罐标记"},

	// ── Conpot（工控蜜罐）────────────────────────────────────────────
	{id: "conpot-body", source: "body", severity: "high", weight: 0.6,
		pattern: regexp.MustCompile(`(?i)\bconpot\b`),
		detail:  "响应内容含 Conpot 工控蜜罐标记"},
	// 真实西门子 PLC 也会回这些标识，单条不足以定性，权重压低。
	{id: "conpot-siemens", source: "banner", severity: "low", weight: 0.2,
		pattern: regexp.MustCompile(`(?i)SIMATIC|S7-1[2-5]00|Siemens\s+S7`),
		detail:  "Banner 出现西门子工控标识（真实 PLC 亦如此，需结合其他特征）"},

	// ── Snare / Elasticpot（被动特征偏弱，低权重）─────────────────────
	{id: "snare-aiohttp-header", source: "header", severity: "low", weight: 0.2,
		pattern: regexp.MustCompile(`(?i)Server\s*:\s*Python/[\d.]+\s+aiohttp/[\d.]+`),
		detail:  "Server 头为 Python aiohttp（Snare 蜜罐常见，真实 aiohttp 服务亦如此）"},
	{id: "elasticpot-body", source: "body", severity: "low", weight: 0.2,
		pattern: regexp.MustCompile(`(?i)index_not_found_exception`),
		detail:  "Elasticsearch 报 index_not_found_exception（ElasticPot 特征，真实 ES 亦如此）"},

	// ── 其他单协议蜜罐 ───────────────────────────────────────────────
	{id: "mailoney-banner", source: "banner", severity: "high", weight: 0.6,
		pattern: regexp.MustCompile(`(?i)mailoney`),
		detail:  "Banner 含 Mailoney SMTP 蜜罐标记"},
	{id: "gaspot-banner", source: "banner", severity: "high", weight: 0.6,
		pattern: regexp.MustCompile(`(?i)gaspot`),
		detail:  "Banner 含 GasPot 工控蜜罐标记"},
	{id: "adbhoney-banner", source: "banner", severity: "high", weight: 0.6,
		pattern: regexp.MustCompile(`(?i)adbhoney`),
		detail:  "Banner 含 ADBHoney 蜜罐标记"},
	{id: "heralding-banner", source: "banner", severity: "medium", weight: 0.5,
		pattern: regexp.MustCompile(`(?i)heralding`),
		detail:  "Banner 含 Heralding 蜜罐标记"},
	{id: "endlessh-banner", source: "banner", severity: "high", weight: 0.6,
		pattern: regexp.MustCompile(`(?i)endlessh`),
		detail:  "Banner 含 Endlessh SSH tarpit 标记"},

	// ── 显式自述与诱饵 ───────────────────────────────────────────────
	// 中文只认「自述」语境：安全厂商的官网、文章里出现「蜜罐」两个字再正常不过，
	// 裸词命中会把这类站点直接判成蜜罐。
	{id: "self-declared-honeypot", source: "body", severity: "high", weight: 0.8,
		pattern: regexp.MustCompile(`(?i)(?:this\s+is\s+a\s+honeypot|honeypot\s+detected|you\s+have\s+been\s+trapped|本(?:系统|网站|页面|服务|主机)为?蜜罐|这是(?:一个|一台)?蜜罐|蜜罐(?:系统|平台|环境))`),
		detail:  "响应内容显式自述为蜜罐"},
	{id: "canarytoken", source: "body", severity: "high", weight: 0.7,
		pattern: regexp.MustCompile(`(?i)canarytokens?\.(?:com|org|net)|canary\s+token`),
		detail:  "响应内容含 Canarytoken 诱饵标记"},
	{id: "honey-path", source: "body", severity: "medium", weight: 0.4,
		pattern: regexp.MustCompile(`(?i)/(?:honey|honeypot|trap)[/.\w-]*\.(?:php|html|jsp|asp)`),
		detail:  "响应引用了疑似诱饵路径"},

	// ── 伪造应答的常见破绽 ───────────────────────────────────────────
	{id: "fake-ssh-version", source: "banner", severity: "medium", weight: 0.4,
		pattern: regexp.MustCompile(`^SSH-2\.0-OpenSSH_(?:5\.1p1|6\.0p1|7\.9p1)\s+Debian`),
		detail:  "SSH banner 为多款蜜罐镜像的默认版本组合"},
	{id: "fake-router-login", source: "body", severity: "low", weight: 0.2,
		pattern: regexp.MustCompile(`(?i)router\s+login|default\s+password\s*:\s*admin`),
		detail:  "页面自述默认口令（伪造设备登录页常见）"},
}

func init() {
	sigs = append(sigs, extraSigs...)
}
