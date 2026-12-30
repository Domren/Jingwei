package scanner

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 逻辑漏洞检测（确定性、全自动、只证明存在性）。
//
// 与 AI 手工越权测试同一套判定标准，但内置成不依赖 LLM 的固定基线：
//   - 未授权访问：去掉凭据仍能拿到受保护数据
//   - 水平越权 IDOR：改 id 参数拿到他人数据
//   - 垂直越权：低权会话访问管理端点拿到管理数据
//   - 认证绕过：路径归一化变形绕过模块鉴权
//   - 未授权文件上传：仅上传无害检测文件（.txt 标记），绝不上传可执行载体
//
// 安全闸（硬约束，不靠提示词自律）：
//   - 只发只读方法（GET/HEAD/OPTIONS）与安全的读 POST；DELETE/PUT/PATCH 一律不发
//   - 命中 delete/remove/drop/destroy/clear/wipe 等写端点直接跳过，一个包都不发
//   - 上传只用 text/plain 的 .txt 无害标记文件，扩展名/内容双重白名单
//   - 每端点限速 + 并发上限，避免把目标打挂

// LogicEndpoint 是一个待测的 Web 接口（来自资产测绘 / JS 提取 / 目录枚举）。
type LogicEndpoint struct {
	URL       string
	Method    string
	Params    []string // 参数名（query/path/body），用于 IDOR 变形
	Cookie    string   // 该端点已建立的会话（可空）
	AuthToken string   // 该端点已建立的 Bearer 会话（可空）
	Source    string   // dictionary / robots / sitemap / page / js / dir
}

// LogicOptions 控制探测范围与节奏。
type LogicOptions struct {
	Concurrency    int
	Timeout        time.Duration
	Proxy          string
	MaxEndpoints   int
	LowPrivCookie  string // 低权会话（垂直越权用）
	HighPrivCookie string // 高权会话（对照基线用）
	LowPrivToken   string // 低权 Bearer 会话
	HighPrivToken  string // 高权 Bearer 会话
	AllowUpload    bool   // 是否做未授权上传探测（默认开，仅无害文件）
	// AllowStatefulProbes 是否允许有副作用的探测（并发竞态扣减 POST）。
	// 默认关闭：竞态探测会真的向目标发扣减请求，且在不验证状态变更的前提下
	// 无法证明超扣，属于「有风险且判不准」，只在对授权靶场开启时打开。
	AllowStatefulProbes bool
	// JS 提取的鉴权参数名与硬编码值，用于「传空/传硬编码」认证绕过探测。
	AuthParams    []string          // JS 里的鉴权参数名（sign/token/authCode/key/salt...）
	HardcodedAuth map[string]string // JS 里硬编码的鉴权值（参数名→值）
	Logf          func(format string, args ...any)
}

func (o LogicOptions) normalized() LogicOptions {
	if o.Concurrency <= 0 {
		o.Concurrency = 6
	}
	if o.Concurrency > 16 {
		o.Concurrency = 16
	}
	if o.Timeout <= 0 {
		o.Timeout = 12 * time.Second
	}
	if o.MaxEndpoints <= 0 {
		o.MaxEndpoints = 200
	}
	return o
}

// 逻辑漏洞类别。
const (
	LogicUnauthorized = "unauthorized_access" // 未授权访问
	LogicIDOR         = "idor"                // 水平越权
	LogicVertical     = "vertical_privilege"  // 垂直越权
	LogicAuthBypass   = "auth_bypass"         // 认证绕过
	LogicUpload       = "unauthorized_upload" // 未授权文件上传
	LogicBrokenAuth   = "broken_auth"         // 未授权令牌获取 / 任意用户登录
)

// LogicFinding 是一条已证明存在性的逻辑漏洞（附原始报文，可复现）。
type LogicFinding struct {
	Kind             string
	URL              string
	Method           string
	Title            string
	Detail           string
	Severity         string
	StatusCode       int
	Request          string
	Response         string
	BaselineRequest  string
	BaselineResponse string
	// 以下为链式检测内部字段，不写进日志；Detail/Chain 才是展示与落库内容。
	Chain         string
	SessionCookie string
	AuthToken     string
	TestUsername  string
	TestPassword  string
}

// 受保护数据回显特征：判定收敛在 logicgate.go 的 logicHasDataField()——
// 要求结构化字段的**值非空**，因此 {"username":""}、{"token":null}、
// {"amount":0} 都不算「访问到了数据」（生产上 4 条 unauthorized_access
// 就是因为只看 `"key"\s*:` 不看值而误报的）。

// 登录页/拒绝页特征：命中这些说明没拿到数据，不能判未授权。
var logicLoginMarkers = regexp.MustCompile(`(?i)(login|signin|sign-in|登录|登陆|用户名|密码|password|<form[^>]+login|access denied|forbidden|未授权|请先登录|会话失效|token (expired|invalid)|unauthorized)`)

// 认证类端点：本就公开（登录/注册/发令牌），不算未授权访问漏洞。
var logicAuthPath = regexp.MustCompile(`(?i)(/login|/signin|/sign-in|/register|/signup|/auth|/oauth|/sso|/token|/captcha|/verify-code|/send-code|/logout|登录|注册|验证码)`)

// 令牌/会话签发特征：认证端点无凭据即返回这些，说明可未授权拿到令牌/会话（任意用户登录）。
var logicTokenMarkers = regexp.MustCompile(`(?i)("(token|access_token|accessToken|refresh_token|jwt|session|sessionId|sessionid|ticket|credential)"\s*:|eyJ[A-Za-z0-9_-]{10,}\.|set-cookie|"(ok|success|login|authenticated)"\s*:\s*true)`)

// 写端点/高危动作：命中即整条跳过，绝不发包（delete/remove 等内置拦截）。
var logicDangerousPath = regexp.MustCompile(`(?i)(delete|remove|drop|destroy|clear|wipe|flush|purge|truncate|reset|shutdown|reboot|exec|cmd|command|eval|install|uninstall|format|kill|terminate|erase|del\b|rm\b|批量删除|清空|销毁|重置)`)

// 上传端点识别。
var logicUploadPath = regexp.MustCompile(`(?i)(upload|fileupload|file_upload|attach|attachment|import|uploadfile|上传)`)

// 管理端点识别（垂直越权目标）。
var logicAdminPath = regexp.MustCompile(`(?i)(/admin|/manage|/manager|/backend|/system|/console|/dashboard|/api/admin|/api/manage|/api/system|/admin/|管理|后台)`)

// 数字 id 参数（IDOR 变形目标）。
var logicIDParam = regexp.MustCompile(`(?i)^(id|uid|userid|user_id|orderId|order_id|oid|pid|cid|aid|fid|tid|mid|sid|no|num|编号|用户id|订单id)$`)

// logicSafeMethod 只允许只读方法与安全读 POST；写方法一律拒绝。
func logicSafeMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost:
		return true
	default:
		return false
	}
}

// logicPathDangerous 判断 URL 路径是否含高危写动作。
func logicPathDangerous(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	return logicDangerousPath.MatchString(u.Path) || logicDangerousPath.MatchString(u.RawQuery)
}

// LogicPathDangerous 供编排层在排队前过滤写端点（与探测器内部同一口径）。
func LogicPathDangerous(rawURL string) bool { return logicPathDangerous(rawURL) }

// LogicProbe 对一批端点做确定性逻辑漏洞探测，返回已证明存在性的发现。
// 只禁止删除与篡改，POST 允许；命中删除/篡改端点直接跳过。
func LogicProbe(ctx context.Context, endpoints []LogicEndpoint, opts LogicOptions) []LogicFinding {
	opts = opts.normalized()
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	client := NewDeepClientWithProxy(opts.Timeout, opts.Proxy)

	// 去重 + 安全过滤 + 截断
	seen := map[string]bool{}
	clean := make([]LogicEndpoint, 0, len(endpoints))
	for _, e := range endpoints {
		e.URL = strings.TrimSpace(e.URL)
		if e.URL == "" {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		if !logicSafeMethod(e.Method) {
			continue
		}
		if logicPathDangerous(e.URL) {
			logf("逻辑漏洞：跳过写端点 %s（内置高危拦截）", e.URL)
			continue
		}
		key := strings.ToUpper(e.Method) + " " + e.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, e)
		if len(clean) >= opts.MaxEndpoints {
			break
		}
	}
	if len(clean) == 0 {
		return nil
	}

	// 阶段 0（一环扣一环）：按 origin 发现 API 契约 → 解析接口 → 只拦删除/篡改 →
	// 自动尝试 GET/HEAD/POST 接口 → 把契约接口并入端点池，让认证绕过/身份伪造等探测器继续串联。
	origins := map[string]bool{}
	for _, e := range clean {
		if o := probeOriginOf(e.URL); o != "" {
			origins[o] = true
		}
	}
	findings := []LogicFinding{}
	for o := range origins {
		if ctx.Err() != nil {
			break
		}
		fs, derived := ProbeAPIDocsWithChain(ctx, client, o, opts)
		findings = append(findings, fs...)
		for _, de := range derived {
			key := strings.ToUpper(de.Method) + " " + de.URL
			if seen[key] {
				continue
			}
			seen[key] = true
			clean = append(clean, de)
		}
	}
	logf("逻辑漏洞：开始探测 %d 个端点（并发 %d，禁删除/篡改）", len(clean), opts.Concurrency)

	sem := make(chan struct{}, opts.Concurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range clean {
		if ctx.Err() != nil {
			break
		}
		e := clean[i]
		wg.Add(1)
		sem <- struct{}{}
		go func(ep LogicEndpoint) {
			defer wg.Done()
			defer func() { <-sem }()
			fs := probeLogicEndpoint(ctx, client, ep, opts)
			// CSRF 检测（按端点）
			if f, ok := ProbeCSRF(ctx, client, ep, opts); ok {
				fs = append(fs, f)
			}
			if len(fs) > 0 {
				mu.Lock()
				findings = append(findings, fs...)
				mu.Unlock()
			}
		}(e)
	}
	wg.Wait()

	// 按 origin 做敏感信息泄露扫描（API 文档已在阶段 0 完成链式尝试）。
	loginURLs := map[string]bool{}
	for _, e := range clean {
		if logicAuthPath.MatchString(e.URL) {
			loginURLs[e.URL] = true
		}
	}
	for o := range origins {
		if ctx.Err() != nil {
			break
		}
		sf := ProbeSensitiveFiles(ctx, client, o, opts)
		mu.Lock()
		findings = append(findings, sf...)
		// 深度规则：未授权 SQL 接口 / 对象存储 / SOAP / Actuator / 运行日志 / 开放注册 / OAuth / 改密
		findings = append(findings, ProbeSQLInterface(ctx, client, o, opts)...)
		findings = append(findings, ProbeObjectStorage(ctx, client, o, opts)...)
		findings = append(findings, ProbeSOAP(ctx, client, o, opts)...)
		findings = append(findings, ProbeActuator(ctx, client, o, opts)...)
		findings = append(findings, ProbeRuntimeLog(ctx, client, o, opts)...)
		if f, ok := ProbeOpenRegistration(ctx, client, o, opts); ok {
			findings = append(findings, f)
		}
		if f, ok := ProbeAccountCreate(ctx, client, o, opts); ok {
			findings = append(findings, f)
		}
		if f, ok := ProbeOAuthCallback(ctx, client, o, opts); ok {
			findings = append(findings, f)
		}
		if f, ok := ProbePwdChangeNoOld(ctx, client, o, opts); ok {
			findings = append(findings, f)
		}
		// fix7c 新增：密码重置 / JWT / 会话固定 / SSRF / 备份文件 / 错误页 / JS 密钥
		findings = append(findings, ProbePwdReset(ctx, client, o, opts)...)
		findings = append(findings, ProbeJWT(ctx, client, o, opts)...)
		findings = append(findings, ProbeSessionFixation(ctx, client, o, opts)...)
		findings = append(findings, ProbeSSRF(ctx, client, o, opts)...)
		findings = append(findings, ProbeBackupFile(ctx, client, o, opts)...)
		findings = append(findings, ProbeErrorPage(ctx, client, o, opts)...)
		findings = append(findings, ProbeJSKey(ctx, client, o, opts)...)
		// fix13 新增：mass_assignment / open_redirect / lockout_bypass / cookie_attr / sec_headers / payment_logic / race_condition
		findings = append(findings, ProbeMassAssignment(ctx, client, o, opts)...)
		findings = append(findings, ProbeOpenRedirect(ctx, client, o, opts)...)
		if f, ok := ProbeLockoutBypass(ctx, client, o, opts); ok {
			findings = append(findings, f)
		}
		findings = append(findings, ProbePaymentLogic(ctx, client, o, opts)...)
		findings = append(findings, ProbeRaceCondition(ctx, client, o, opts)...)
		mu.Unlock()
	}
	// 账号枚举：对登录端点做错误差分
	for lu := range loginURLs {
		if ctx.Err() != nil {
			break
		}
		if f, ok := ProbeUserEnum(ctx, client, lu, opts); ok {
			mu.Lock()
			findings = append(findings, f)
			mu.Unlock()
		}
		// 默认/弱口令登录接管（critical）
		if f, ok := ProbeDefaultCred(ctx, client, lu, opts); ok {
			mu.Lock()
			findings = append(findings, f)
			mu.Unlock()
		}
		// 验证码空值/缺字段绕过
		if f, ok := ProbeCaptchaBypass(ctx, client, lu, opts); ok {
			mu.Lock()
			findings = append(findings, f)
			mu.Unlock()
		}
		// 验证码类型混淆（code={}）
		if f, ok := ProbeCaptchaTypeConfusion(ctx, client, lu, opts); ok {
			mu.Lock()
			findings = append(findings, f)
			mu.Unlock()
		}
	}

	// 链式阶段：账号创建/登录绕过/凭据泄露得到会话后，继续测同源 IDOR、垂直越权与 CORS。
	findings = append(findings, runLogicChains(ctx, client, clean, findings, opts)...)

	// 同一 URL + 同一 Kind 只保留一条（链式尝试与端点池可能重叠）。
	findings = dedupeLogicFindings(findings)

	// ---- 统一闸门（fix25）----
	// 逐个探测器打补丁治标不治本：24 个探测器完全没有「拒绝响应」检查，
	// 且特征正则普遍含路径关键词（mysql_error / api-docs / druid / .svn），
	// 响应里回显的请求路径会被当成命中。在汇总处一次过滤干净。
	findings = filterUnprovenFindings(findings, logf)

	logf("逻辑漏洞：探测完成，证明存在 %d 条逻辑漏洞", len(findings))
	return findings
}

// logicDifferentialKinds 是「靠拒绝与否做差分」的探测器种类。
// 它们的证据里天然会出现「拒绝/失败」字样，不能用拒绝信封规则一刀切丢弃。
var logicDifferentialKinds = map[string]bool{
	"user_enumeration":            true, // 账号枚举：比对两种错误信息
	"account_lockout_bypass":      true, // 锁定绕过：比对锁定与未锁定
	"captcha_bypass":              true, // 验证码绕过：比对有无验证码
	"captcha_type_confusion":      true,
	"captcha_client_cookie":       true,
	"default_credential":          true, // 默认口令：靠登录成功与否判定
	"session_fixation":            true, // 会话固定：比对会话是否被复用
	"cors_misconfiguration":       true, // CORS：比对有无 Origin 头
	"xff_access_bypass":           true, // XFF 绕过：比对有无伪造头
	"sign_bypass":                 true, // 签名绕过：比对有无签名
	"static_cookie_bypass":        true, // 静态 cookie 绕过
	"oauth_callback_bypass":       true, // OAuth 回调：比对 code 校验
	"password_change_no_old":      true, // 改密无旧密码：比对新旧密码校验
	"password_reset_manipulation": true, // 密码重置：比对令牌校验
	"broken_auth":                 true, // 未授权令牌：比对令牌有效性
	"race_condition":              true, // 竞态：比对并发结果
	"payment_logic_bypass":        true, // 支付逻辑：比对金额校验
	"open_redirect":               true, // 开放重定向：比对跳转目标
	"credential_login":            true, // 泄露凭据登录：靠登录成功与否
	"identity_forgery":            true, // 身份伪造：比对令牌/会话
	// unauthorized_write 的判定依据是「空负载触发业务校验而非鉴权拒绝」：
	// 响应带 code:500 / 业务错误文案恰恰证明请求到达了业务层（有鉴权会先 401/403）。
	// 它是差分型，不能用拒绝信封规则丢弃。
	"unauthorized_write": true,
	// 未授权访问 / 越权类：响应里的「无权限」字样是判定的一部分。
	"unauthorized_access": true,
	"idor":                true,
	"vertical_privilege":  true,
}

// dedupeLogicFindings 按 (Kind, URL, Method) 去重，保留首次出现（API 链证据优先）。
func dedupeLogicFindings(findings []LogicFinding) []LogicFinding {
	seen := map[string]bool{}
	out := make([]LogicFinding, 0, len(findings))
	for _, f := range findings {
		key := f.Kind + "|" + f.Method + "|" + f.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// filterUnprovenFindings 丢弃「证据不成立」的 findings。
//
// 规则 A：响应体是拒绝/失败信封 → 丢弃（差分型探测器除外）。
// 规则 B：响应体剥掉回显的请求 URL 与路径后，finding 声称的敏感内容不在其中 → 丢弃。
func filterUnprovenFindings(findings []LogicFinding, logf func(string, ...any)) []LogicFinding {
	if len(findings) == 0 {
		return findings
	}
	out := make([]LogicFinding, 0, len(findings))
	droppedDeny := 0
	droppedEcho := 0
	for _, f := range findings {
		body := responseBodyOf(f.Response)

		// 规则 A：拒绝/失败信封，且响应里没有实质数据。
		// HTTP 200 + {"code":401,"msg":"认证失败"} 这类国产框架写法必须拦掉。
		//
		// 附加「无数据字段」条件：有些响应带 code:500 但同时返回了业务数据
		// （错误页里夹带用户信息），那仍是信息泄露，不能只看信封关键词就丢。
		if !logicDifferentialKinds[f.Kind] && body != "" {
			if (reAuthFailure.MatchString(body) || reServerFailure.MatchString(body)) &&
				!logicHasDataField(body) {
				droppedDeny++
				logf("逻辑漏洞：丢弃 %s（%s）—— 响应实为拒绝/失败信封且无数据", f.Kind, f.URL)
				continue
			}
		}

		// 规则 B：证据只存在于被回显的部分。
		//
		// 注意不能简单判「剥离后找不到引用值就丢」—— detail 里常引用
		// 请求路径本身（"路径：/api/admin/users"），而路径正是被剥掉的东西，
		// 那样会把真实越权判定误杀（TestRegression_ChainAccountCreateLoginThenVertical）。
		// 正确口径：引用值在**原始**响应里存在、剥掉回显后就不存在，
		// 才说明这条证据完全来自回显。
		if body != "" && f.URL != "" {
			stripped := stripEchoedRequestDeep(body, f.URL)
			if evidenceOnlyFromEcho(f, body, stripped) {
				droppedEcho++
				logf("逻辑漏洞：丢弃 %s（%s）—— 证据只存在于被回显的请求路径中", f.Kind, f.URL)
				continue
			}
		}

		out = append(out, f)
	}
	if droppedDeny > 0 || droppedEcho > 0 {
		logf("逻辑漏洞：统一闸门丢弃 %d 条（拒绝信封 %d / 回显无证据 %d）",
			droppedDeny+droppedEcho, droppedDeny, droppedEcho)
	}
	return out
}

// responseBodyOf 从 formatLogicResponse 的输出里取出响应体部分。
// 格式：首行 "HTTP <code>"，随后若干 "Key: Value" 头，空行之后是 body。
func responseBodyOf(formatted string) string {
	if formatted == "" {
		return ""
	}
	parts := strings.SplitN(formatted, "\n\n", 2)
	if len(parts) == 2 {
		return parts[1]
	}
	// 没有空行分隔时，退回整体（保守：让规则 A 仍能匹配到信封关键词）
	return formatted
}

// stripEchoedRequestDeep 剥掉响应体里回显的请求 URL、路径与常见变形。
//
// stripEchoedRequest 只处理完整 URL 与注入载荷；这里额外剥掉单独的
// path（/data/mysql_error_trace.inc），因为很多错误信封只回显路径不回显
// 完整 URL —— #3013 就是这样绕过 fix23 的闸门的。
func stripEchoedRequestDeep(body, reqURL string) string {
	out := body
	cands := []string{reqURL}
	if u, err := url.Parse(reqURL); err == nil {
		if u.Path != "" && u.Path != "/" {
			cands = append(cands, u.Path)
			// 带查询串的完整 path
			if u.RawQuery != "" {
				cands = append(cands, u.Path+"?"+u.RawQuery)
			}
			// 去掉尾斜杠 / 前导斜杠的变形
			cands = append(cands, strings.TrimSuffix(u.Path, "/"))
			if !strings.HasPrefix(u.Path, "/") {
				cands = append(cands, "/"+u.Path)
			}
		}
		if u.Host != "" {
			cands = append(cands, u.Host)
		}
	}
	// 长候选先替换，避免短路径先吃掉长 URL 的一部分
	sort.Slice(cands, func(i, j int) bool { return len(cands[i]) > len(cands[j]) })
	for _, c := range cands {
		if c == "" {
			continue
		}
		out = strings.ReplaceAll(out, c, " ")
	}
	return out
}

// evidenceOnlyFromEcho 判断 finding 引用的证据是否**完全来自被回显的请求路径**。
//
// 判定口径：detail 里引用的具体值，在原始响应里存在，但剥掉回显的 URL/path
// 后就不存在 —— 说明这条证据是回显造出来的，不是服务端真实返回的内容。
//
// 只在「至少有一个引用值来自回显」且「没有任何引用值在剥离后仍存活」时返回 true，
// 避免误杀（detail 引用路径本身是常见写法）。
func evidenceOnlyFromEcho(f LogicFinding, rawBody, strippedBody string) bool {
	if rawBody == "" || strippedBody == "" {
		return false
	}
	fromEcho := 0
	survives := 0
	for _, quoted := range reEvidenceQuoted.FindAllStringSubmatch(f.Detail, -1) {
		if len(quoted) < 2 {
			continue
		}
		v := strings.TrimSpace(quoted[1])
		if len(v) < 4 {
			continue
		}
		inRaw := strings.Contains(rawBody, v)
		inStripped := strings.Contains(strippedBody, v)
		switch {
		case inRaw && !inStripped:
			fromEcho++
		case inStripped:
			survives++
		}
	}
	// 有证据来自回显，且没有任何证据在剥离后存活 → 整条都是回显造出来的。
	return fromEcho > 0 && survives == 0
}

// reEvidenceQuoted 匹配 detail 里用中文冒号/等号引出的具体证据值。
// 例："数据库连接串：jdbc:mysql://10.0.0.5:3306/app。"、"内部路径：/var/www/a.php。"
var reEvidenceQuoted = regexp.MustCompile(`(?:连接串|路径|IP|凭据|用户名|语句|配置项)[：:]\s*([^。；;\n]{4,120})`)

// probeOriginOf 取 URL 的 scheme://host:port。
func probeOriginOf(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// probeLogicEndpoint 对单个端点跑各类逻辑探测。
func probeLogicEndpoint(ctx context.Context, client *DeepClient, ep LogicEndpoint, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" {
		method = http.MethodGet
	}

	// 基线：带会话请求（若有），记录正常响应。
	baseReq := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout}
	applyLogicAuth(&baseReq, ep.Cookie, ep.AuthToken)
	base := client.Do(ctx, baseReq)

	// 1) 未授权访问：不带任何凭据即可拿到受保护数据（自带「本就公开」排除）。
	// API 契约派生端点已由 API 链完成实证调用，避免重复报同一接口。
	if ep.Source != "api-docs" {
		if f, ok := probeUnauthorized(ctx, client, ep, method, base, opts); ok {
			out = append(out, f)
		}
	}

	// 1a) 认证绕过：路径归一化 / Header 注入 / HTTP 方法篡改绕过鉴权。
	if f, ok := probeAuthBypass(ctx, client, ep, method, base, opts); ok {
		out = append(out, f)
	}

	// 越权类仍停用：probeIDOR / probeVertical。
	// 停用原因不是规则误报，而是原理上无法成立——这两类判定都需要「高低权会话基线」
	// （opts.HighPrivCookie / opts.LowPrivCookie）做对照，而批量任务普遍不提供这两个参数。
	// 没有基线时，「改 id 拿到别的记录」无法区分「越权」与「id 本就可枚举」。
	// 函数实现保留在文件内（未删除）；只有在会话链（logicchain）确实拿到高低权会话时才调用。
	//
	// 1b) 未授权令牌/任意用户登录：认证端点无凭据即签发令牌/会话 → 命中。
	if f, ok := probeBrokenAuth(ctx, client, ep, method, opts); ok {
		out = append(out, f)
	}

	// 5) 未授权文件上传：仅无害 .txt 标记文件。
	if opts.AllowUpload && logicUploadPath.MatchString(ep.URL) {
		if f, ok := probeUpload(ctx, client, ep, opts); ok {
			out = append(out, f)
		}
	}

	// 6) 敏感信息泄露：调试页/报错堆栈/phpinfo/源码（对基线响应判定）。
	if reason, ok := DetectInfoLeak(base); ok {
		out = append(out, LogicFinding{
			Kind: LogicInfoLeak, URL: ep.URL, Method: method,
			Title: "敏感信息泄露", Detail: reason,
			Severity: "medium", StatusCode: base.StatusCode,
			Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
		})
	}

	// 7) 凭据明文泄露 → 登录接管链。
	if field, val, ok := DetectCredLeak(base); ok {
		out = append(out, LogicFinding{
			Kind: LogicCredLeak, URL: ep.URL, Method: method,
			Title: "凭据明文泄露", Detail: "接口明文回显 " + field + " 字段（值 " + maskSecret(val) + "），泄露可复用凭据。",
			Severity: "high", StatusCode: base.StatusCode,
			Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
		})
		// 用泄露凭据尝试登录接管（只取会话，不做破坏操作）
		username := extractUsername(base.Body)
		if username != "" {
			for _, loginURL := range logicLoginCandidates(ep.URL) {
				if f, ok := ProbeCredLogin(ctx, client, loginURL, username, val, opts); ok {
					out = append(out, f)
					break
				}
			}
		}
	}

	// 8) 验证码缺陷：验证码答案明文下发（对验证码类端点）。
	if regexp.MustCompile(`(?i)(captcha|verifycode|imagecode|checkcode|validatecode|yzm|验证码)`).MatchString(ep.URL) {
		if reason, ok := DetectCaptchaWeak(base); ok {
			out = append(out, LogicFinding{
				Kind: LogicCaptchaWeak, URL: ep.URL, Method: method,
				Title: "验证码缺陷", Detail: reason,
				Severity: "medium", StatusCode: base.StatusCode,
				Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
			})
		}
	}

	// 9) 硬编码密钥：JS/文本响应里的云凭据/私钥/API Key。
	if secret, ok := DetectHardcodedSecret(base.Body); ok {
		out = append(out, LogicFinding{
			Kind: LogicHardcodedSecret, URL: ep.URL, Method: method,
			Title: "硬编码密钥/凭据", Detail: "响应/JS 中发现硬编码 " + secret + "，可被直接利用。",
			Severity: "high", StatusCode: base.StatusCode,
			Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
		})
	}

	// 10) CORS 配置错误（反射任意 Origin 且允许凭据）。
	if f, ok := ProbeCORS(ctx, client, ep, opts); ok {
		out = append(out, f)
	}

	// 11) X-Forwarded-For 伪造绕过 IP 门禁（对 403/401 端点）。
	if f, ok := ProbeXFFBypass(ctx, client, ep, base, opts); ok {
		out = append(out, f)
	}

	// 12) 路径穿越未授权读敏感文件（对文件读取类端点）。
	if f, ok := ProbeFileRead(ctx, client, ep, opts); ok {
		out = append(out, f)
	}

	// 13) 签名校验绕过（对带 sign 参数且基线报签名错误的端点）。
	if f, ok := ProbeSignBypass(ctx, client, ep, base, opts); ok {
		out = append(out, f)
	}

	// 14) JS 传参认证绕过：用 JS 提取的鉴权参数传空值/硬编码值尝试绕过。
	out = append(out, probeParamAuthBypass(ctx, client, ep, base, opts)...)

	// 15) 身份请求头/Cookie 伪造绕过（对 401/403 端点）。
	if f, ok := ProbeIdentityForge(ctx, client, ep, base, opts); ok {
		out = append(out, f)
	}
	// 16) 401 下发有效静态 Cookie 绕过。
	if f, ok := ProbeStaticCookieBypass(ctx, client, ep, base, opts); ok {
		out = append(out, f)
	}
	// 17) 目录浏览。
	if f, ok := ProbeDirListing(ctx, client, ep, opts); ok {
		out = append(out, f)
	}
	// 18) 源码/连接串泄露。
	if reason, ok := DetectSourceOrConnLeak(base); ok {
		out = append(out, LogicFinding{
			Kind: LogicSourceLeak, URL: ep.URL, Method: method, Title: "源码/连接串泄露", Detail: reason,
			Severity: "high", StatusCode: base.StatusCode,
			Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
		})
	}
	// 19) 暗链/内容篡改。
	if reason, ok := DetectDefacement(base, ep.URL); ok {
		out = append(out, LogicFinding{
			Kind: LogicDefacement, URL: ep.URL, Method: method, Title: "暗链/内容篡改", Detail: reason,
			Severity: "high", StatusCode: base.StatusCode,
			Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
		})
	}
	// 20) Webshell 后门可读。
	if reason, ok := DetectWebshell(base); ok {
		out = append(out, LogicFinding{
			Kind: LogicWebshell, URL: ep.URL, Method: method, Title: "Webshell 后门可读", Detail: reason,
			Severity: "critical", StatusCode: base.StatusCode,
			Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
		})
	}
	// 20b) 对象存储桶匿名列举（对任意返回 ListBucket XML 的端点，不限根路径）。
	// 判定口径与 logicdeep.go 的 looksLikeListBucketXML 一致：必须出现
	// ListBucketResult / ListAllMyBucketsResult 协议根元素且带实际结构。
	// 原实现的 `<Contents>` / `<Key>` / `<Name>` / `<Prefix>` 组合太宽，泛化 XML 页面
	// 也会命中。
	if looksLikeListBucketXML(base.Body) {
		out = append(out, LogicFinding{
			Kind: LogicObjectStorage, URL: ep.URL, Method: method, Title: "对象存储桶匿名可列举",
			Detail:   "端点匿名返回 ListBucket 结果，泄露桶名与对象目录，可进一步匿名下载业务附件。",
			Severity: "high", StatusCode: base.StatusCode,
			Request: formatLogicRequest(baseReq), Response: formatLogicResponse(base),
		})
	}
	// 21) 未授权写接口（无害探针证明缺鉴权）。
	if f, ok := ProbeUnauthWrite(ctx, client, ep, base, opts); ok {
		out = append(out, f)
	}
	// 22) 本地文件包含（LFI）。
	if f, ok := ProbeLFI(ctx, client, ep, opts); ok {
		out = append(out, f)
	}
	// 23) 验证码客户端 Cookie 自设（对留言/提交类端点）。
	if regexp.MustCompile(`(?i)(message|guestbook|comment|feedback|留言|submit)`).MatchString(ep.URL) {
		if f, ok := ProbeCaptchaClientCookie(ctx, client, ep.URL, opts); ok {
			out = append(out, f)
		}
	}
	return out
}

// extractUsername 从响应里提取用户名字段（用于凭据登录链）。
func extractUsername(body string) string {
	m := regexp.MustCompile(`(?i)"(username|user_name|userName|account|login|user|admin_name|name)"\s*:\s*"([^"]{2,40})"`).FindStringSubmatch(body)
	if m != nil {
		return m[2]
	}
	return ""
}

// logicLoginCandidates 由端点 URL 推导常见登录入口（凭据登录链用）。
func logicLoginCandidates(rawURL string) []string {
	o := probeOriginOf(rawURL)
	if o == "" {
		return nil
	}
	return []string{
		o + "/login", o + "/admin/login", o + "/api/login",
		o + "/admin/loginvalidate.php", o + "/api/auth/login", o + "/user/login",
	}
}

// looksLikeData 判断响应是否回显了受保护数据（而非登录页/拒绝页/前端脚手架）。
func looksLikeData(resp DeepResponse) bool {
	if resp.StatusCode != http.StatusOK || isStaticResponse(resp) {
		return false
	}
	body := decodeUnicode(resp.Body)
	if reAuthFailure.MatchString(body) || reServerFailure.MatchString(body) {
		return false
	}
	// 前端 HTML 页面（带脚本、无数据表格）不是数据接口，排除以免把首页误判成泄露。
	if isFrontendHTML(resp) {
		return false
	}
	// 登录表单页不是数据接口：这类页面常用 <table> 做布局，会被 reDataTableText
	// 判成「有数据表格」；又含 user/password 输入框，会被 reDataFieldString 命中
	// name=.../user=... 之类属性。生产上 www.texn.cn/admin/ 就是这样被误报成
	// auth_bypass（high）的——它其实只是个后台登录页。
	if isLoginFormPage(body) {
		return false
	}
	if logicLoginMarkers.MatchString(body) && !logicHasDataField(body) {
		return false
	}
	return logicHasDataField(body)
}

// isFrontendHTML 判断响应是否是前端 HTML 页面（含 <html>/<!DOCTYPE 且有 <script>、无 <table>）。
// 这类页面是应用脚手架，其 JS 描述文案里的「用户信息」等词不构成数据泄露证据。
func isFrontendHTML(resp DeepResponse) bool {
	ct := strings.ToLower(resp.Headers.Get("Content-Type"))
	body := resp.Body
	lower := strings.ToLower(body)
	isHTML := strings.Contains(ct, "text/html") || strings.HasPrefix(strings.TrimSpace(lower), "<!doctype html") || strings.Contains(lower, "<html")
	if !isHTML {
		return false
	}
	// 有数据表格的 HTML 仍可能是数据泄露，保留；纯脚手架（有脚本无表格）排除。
	return strings.Contains(lower, "<script") && !strings.Contains(lower, "<table")
}

// isLoginFormPage 判断响应是否是一个「登录表单页」。
//
// 特征：页面里有密码输入框（type="password" 或 name 含 passwd/password），
// 且有 form/输入框结构。这类页面必然含用户名/密码字样与 <table> 布局，
// 会被 logicHasDataField 误判为「返回了业务数据」——但它恰恰证明
// 端点**受保护**（要求登录），不是数据泄露。
func isLoginFormPage(body string) bool {
	if body == "" {
		return false
	}
	lower := strings.ToLower(body)
	hasPwdInput := strings.Contains(lower, `type="password"`) ||
		strings.Contains(lower, `type='password'`) ||
		strings.Contains(lower, "type=password") ||
		rePwdInputName.MatchString(lower)
	if !hasPwdInput {
		return false
	}
	// 必须是个表单页（有 form 或 input），纯 JSON 里的 "password" 字段不算。
	return strings.Contains(lower, "<form") || strings.Contains(lower, "<input")
}

// rePwdInputName 匹配 input 的 name/id 含 passwd/password 的标签。
var rePwdInputName = regexp.MustCompile(`(?i)<input[^>]+(name|id)\s*=\s*["']?[^"'>]*passw[^"'>]*["']?`)

// looksLikeLoginOrDeny 判断响应是否是登录页/拒绝页（说明端点受保护）。
func looksLikeLoginOrDeny(resp DeepResponse) bool {
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Headers.Get("Location")
		if logicLoginMarkers.MatchString(loc) {
			return true
		}
	}
	body := decodeUnicode(resp.Body)
	if isLoginFormPage(body) {
		return true
	}
	return logicLoginMarkers.MatchString(body) && !logicHasDataField(body)
}

func probeUnauthorized(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	// 认证类端点（登录/注册/发令牌）本就公开，不算未授权访问。
	if logicAuthPath.MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	// 无凭据请求
	req := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	if !looksLikeProtectedData(resp) {
		return LogicFinding{}, false
	}
	// HTML 页面还要排除门户页/查询表单：诸暨农商银行公开页导航里的「银行卡」、
	// IIS 打印查询表单里的「身份证号」都被当成了受保护数据。
	if isHTMLDocument(resp) && !looksLikeHTMLDataLeak(decodeUnicode(resp.Body)) {
		return LogicFinding{}, false
	}
	// 若带会话基线也是同样的公开数据，说明本就公开，不算未授权漏洞。
	if ep.Cookie != "" && looksLikeData(base) && similarBody(base.Body, resp.Body) {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind:       LogicUnauthorized,
		URL:        ep.URL,
		Method:     method,
		Title:      "未授权访问",
		Detail:     "不带任何凭据即可访问该接口并获取受保护数据（响应回显数据字段/列表），存在未授权访问漏洞。",
		Severity:   "high",
		StatusCode: resp.StatusCode,
		Request:    formatLogicRequest(req),
		Response:   formatLogicResponse(resp),
	}, true
}

// probeBrokenAuth 检测未授权令牌获取 / 任意用户登录：认证类端点（login/token/auth）
// 不带任何凭据即签发令牌/会话，或可指定任意用户/角色登录。这是真实逻辑漏洞——
// 正常登录必须校验密码，无凭据就能拿到会话等于认证失效。
func probeBrokenAuth(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, opts LogicOptions) (LogicFinding, bool) {
	if !logicAuthPath.MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	// 排除登出/验证码这类不签发令牌的端点
	if regexp.MustCompile(`(?i)(logout|captcha|verify-code|send-code)`).MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	// 路径级负对照：若 origins 下任意不存在的路径都返回同样的「成功」结果，
	// 说明是 catch-all 网关/蜜罐，不能把「无需凭据签发令牌」归为任意用户登录。
	origin := probeOriginOf(ep.URL)
	var control DeepResponse
	if origin != "" {
		control = client.Do(ctx, DeepRequest{Method: "GET", URL: origin + "/__jw_nonexistent_path_9f3a__", Timeout: opts.Timeout})
	}
	// 无凭据请求（GET 或 POST 空体）
	req := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	// 只是 GET 一个登录页面（返回 HTML 或 3xx 跳转），拿到的匿名会话 Cookie 不是
	// 「无凭据签发令牌」：47.97.10.91/admin/login 302 到 "/" 与
	// en.zjshangfeng.com.cn/user/login 301 都被这条误报成了 critical。
	if method == http.MethodGet && (isHTMLDocument(resp) || (resp.StatusCode >= 300 && resp.StatusCode < 400)) {
		return LogicFinding{}, false
	}
	// 登录成功必须有非空令牌或明确成功语义；验证码图片、token:null、失败 Cookie 均不算。
	if !logicLoginSucceeded(resp) {
		return LogicFinding{}, false
	}
	if control.StatusCode > 0 && loginOutcomeSignature(resp) == loginOutcomeSignature(control) {
		return LogicFinding{}, false
	}
	hasSessionCookie := sessionCookieFromResp(resp) != ""
	detail := "认证端点不带任何凭据即签发会话/令牌，存在未授权令牌获取（任意用户登录）漏洞。"
	if hasSessionCookie {
		detail += " 响应直接下发会话 Cookie。"
	}
	// 链式利用：用拿到的令牌/Cookie 访问受保护端点，证明实际危害
	proven := false
	if origin != "" {
		// 受保护端点候选
		protectedPaths := []string{
			"/api/user/info", "/api/user/profile", "/api/admin/info", "/api/me",
			"/api/admin/users", "/api/system/info", "/admin/api/info",
			"/user/info", "/profile", "/admin/index", "/api/dashboard",
			"/api/system/user/list", "/api/menu/list", "/api/role/list",
		}
		var cookie string
		if hasSessionCookie {
			cookie = sessionCookieFromResp(resp)
		}
		var token string
		if !hasSessionCookie {
			// 从响应体提取令牌
			token = authTokenFromBody(resp.Body)
		}
		for _, pp := range protectedPaths {
			if ctx.Err() != nil {
				break
			}
			pu := origin + pp
			req := DeepRequest{Method: "GET", URL: pu, Timeout: opts.Timeout}
			if cookie != "" {
				req.Cookies = []string{cookie}
			}
			if token != "" {
				if req.Headers == nil {
					req.Headers = map[string]string{}
				}
				req.Headers["Authorization"] = "Bearer " + token
			}
			pResp := client.Do(ctx, req)
			pBody := decodeUnicode(pResp.Body)
			if pResp.StatusCode == 200 && !looksLikeLoginOrDeny(pResp) &&
				!reAuthFailure.MatchString(pBody) && !reServerFailure.MatchString(pBody) {
				// 证明能读到受保护数据
				if looksLikeProtectedData(pResp) || regexp.MustCompile(`(?i)("user"|"role"|"username"|"uid"|"menu"|"permission"|"list"|"data")\s*:`).MatchString(pBody) {
					// 提取实际拿到的数据片段
					dataSnippet := ""
					if m := regexp.MustCompile(`(?i)("username"\s*:\s*"([^"]+)"|"name"\s*:\s*"([^"]+)"|"role"\s*:\s*"([^"]+)")`).FindStringSubmatch(pBody); len(m) > 1 {
						dataSnippet = m[0]
					}
					if dataSnippet == "" && len(pBody) > 0 {
						dataSnippet = pBody[:min(len(pBody), 120)]
					}
					detail += fmt.Sprintf(" 链式利用：用该令牌访问 %s 成功读取受保护数据（%s），确认可接管账号。", pp, dataSnippet)
					proven = true
					break
				}
			}
		}
	}
	// 证据闸门：要么链式访问受保护端点成功，要么响应体里确有非空令牌/明确成功语义；
	// 仅有匿名会话 Cookie + 跳转/登录页不算。
	bodyText := decodeUnicode(resp.Body)
	strongBody := !isHTMLDocument(resp) &&
		(reNonNullToken.MatchString(bodyText) || reExplicitSuccess.MatchString(bodyText))
	if !proven && !strongBody {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind:       LogicBrokenAuth,
		URL:        ep.URL,
		Method:     method,
		Title:      "未授权令牌获取 / 任意用户登录",
		Detail:     detail,
		Severity:   "critical",
		StatusCode: resp.StatusCode,
		Request:    formatLogicRequest(req),
		Response:   formatLogicResponse(resp),
	}, true
}

func probeAuthBypass(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return LogicFinding{}, false
	}
	// 只对「带会话能进、无会话被拒」的受保护端点试绕过。
	if !looksLikeLoginOrDeny(base) && base.StatusCode == http.StatusOK {
		// 基线就公开，无需绕过
		return LogicFinding{}, false
	}
	path := u.Path
	if path == "" || path == "/" {
		return LogicFinding{}, false
	}
	variants := logicPathVariants(path)
	for _, v := range variants {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		bu := *u
		bu.Path = v
		bu.RawPath = ""
		testURL := bu.String()
		if logicPathDangerous(testURL) {
			continue
		}
		req := DeepRequest{Method: method, URL: testURL, Timeout: opts.Timeout}
		resp := client.Do(ctx, req)
		if looksLikeBypassSuccess(resp, base) {
			return LogicFinding{
				Kind:             LogicAuthBypass,
				URL:              testURL,
				Method:           method,
				Title:            "认证绕过（路径归一化）",
				Detail:           fmt.Sprintf("原路径 %s 需认证，变形路径 %s 绕过鉴权直接返回受保护数据。", path, v),
				Severity:         "high",
				StatusCode:       resp.StatusCode,
				Request:          formatLogicRequest(req),
				Response:         formatLogicResponse(resp),
				BaselineRequest:  formatLogicRequest(DeepRequest{Method: method, URL: ep.URL}),
				BaselineResponse: formatLogicResponse(base),
			}, true
		}
	}
	// ---- Header 注入绕过 ----
	// X-Original-URL / X-Rewrite-URL 伪造内部路径
	for _, hdr := range []struct{ name, val string }{
		{"X-Original-URL", path},
		{"X-Rewrite-URL", path},
		{"X-Forwarded-For", "127.0.0.1"},
		{"X-Real-IP", "127.0.0.1"},
		{"X-Client-IP", "127.0.0.1"},
		{"X-Originating-IP", "127.0.0.1"},
		{"True-Client-IP", "127.0.0.1"},
	} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		req := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout,
			Headers: map[string]string{hdr.name: hdr.val}}
		resp := client.Do(ctx, req)
		if looksLikeBypassSuccess(resp, base) {
			return LogicFinding{
				Kind:       LogicAuthBypass,
				URL:        ep.URL,
				Method:     method,
				Title:      "认证绕过（Header 注入）",
				Detail:     fmt.Sprintf("伪造 %s: %s 绕过鉴权，直接返回受保护数据。", hdr.name, hdr.val),
				Severity:   "high",
				StatusCode: resp.StatusCode,
				Request:    formatLogicRequest(req),
				Response:   formatLogicResponse(resp),
			}, true
		}
	}
	// ---- 安全 HTTP 方法 / 方法覆盖头绕过 ----
	// 只发 GET/HEAD/OPTIONS/POST 与 X-HTTP-Method-Override: GET；
	// PUT/DELETE/PATCH 属于高危写方法，一律不发。
	for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost} {
		if m == method || logicPathDangerous(ep.URL) {
			continue
		}
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		req := DeepRequest{Method: m, URL: ep.URL, Timeout: opts.Timeout}
		resp := client.Do(ctx, req)
		if looksLikeBypassSuccess(resp, base) && resp.StatusCode != base.StatusCode {
			return LogicFinding{
				Kind:             LogicAuthBypass,
				URL:              ep.URL,
				Method:           m,
				Title:            "认证绕过（HTTP 方法篡改）",
				Detail:           fmt.Sprintf("原方法 %s 被拒，改用 %s 方法绕过鉴权直接返回受保护数据。", method, m),
				Severity:         "high",
				StatusCode:       resp.StatusCode,
				Request:          formatLogicRequest(req),
				Response:         formatLogicResponse(resp),
				BaselineResponse: formatLogicResponse(base),
			}, true
		}
	}
	for _, hdr := range []string{"X-HTTP-Method-Override", "X-Method-Override"} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		req := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout,
			Headers: map[string]string{hdr: "GET"}}
		resp := client.Do(ctx, req)
		if looksLikeBypassSuccess(resp, base) {
			return LogicFinding{
				Kind:             LogicAuthBypass,
				URL:              ep.URL,
				Method:           method,
				Title:            "认证绕过（方法覆盖头）",
				Detail:           fmt.Sprintf("原请求被拒，添加 %s: GET 后绕过鉴权返回受保护数据。", hdr),
				Severity:         "high",
				StatusCode:       resp.StatusCode,
				Request:          formatLogicRequest(req),
				Response:         formatLogicResponse(resp),
				BaselineResponse: formatLogicResponse(base),
			}, true
		}
	}
	return LogicFinding{}, false
}

// looksLikeBypassSuccess 判定绕过尝试是否真的拿到了受保护数据。
// 只认「200 + 受保护数据」：3xx 跳转（http→https 规范化、跳回登录页、跳回首页）不构成
// 绕过证据——生产上 /admin;.js 返回 301 到自身就被误报成认证绕过。
func looksLikeBypassSuccess(resp, base DeepResponse) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	if looksLikeLoginOrDeny(resp) || looksLikeGenericErrorPage(resp.Body) {
		return false
	}
	if isHTMLDocument(resp) && !looksLikeHTMLDataLeak(decodeUnicode(resp.Body)) {
		return false
	}
	return looksLikeProtectedData(resp)
}

// logicPathVariants 生成常见的路径归一化绕过变形。
func logicPathVariants(path string) []string {
	clean := strings.TrimSuffix(path, "/")
	if clean == "" {
		clean = path
	}
	return []string{
		"/" + clean,            // 双斜杠
		"/./" + clean,          // /./
		clean + "/",            // 尾斜杠
		clean + "/.",           // 尾 /.
		clean + ";.js",         // 分号伪静态
		clean + "%20",          // 尾空格
		clean + "..;/",         // Tomcat ..;/
		"/%2e/" + clean,        // 编码点
		strings.ToUpper(clean), // 大小写
	}
}

func probeIDOR(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	// 会话来源：端点自带会话，或编排层取得的高权 Cookie/Bearer 会话。
	sessCookie := ep.Cookie
	if sessCookie == "" {
		sessCookie = opts.HighPrivCookie
	}
	sessToken := ep.AuthToken
	if sessToken == "" {
		sessToken = opts.HighPrivToken
	}
	if sessCookie == "" && sessToken == "" {
		return LogicFinding{}, false // 无会话无法判定越权
	}
	u, err := url.Parse(ep.URL)
	if err != nil {
		return LogicFinding{}, false
	}
	// 找数字 id 参数（query 或 path 末段），生成多个 mutation 值
	mutations := logicIDMutations(u)
	if len(mutations) == 0 {
		return LogicFinding{}, false
	}
	// 带会话取原 id 基线（端点基线可能无会话被拒，这里用会话重取以证明"同会话换 id 拿他人数据"）。
	baseReq := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout}
	applyLogicAuth(&baseReq, sessCookie, sessToken)
	baseResp := client.Do(ctx, baseReq)
	for _, m := range mutations {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		req := DeepRequest{Method: method, URL: m.URL, Timeout: opts.Timeout}
		applyLogicAuth(&req, sessCookie, sessToken)
		resp := client.Do(ctx, req)
		if !looksLikeProtectedData(resp) {
			continue
		}
		// 与原 id 响应不同（拿到他人数据）才算越权；完全相同可能是公开数据。
		if similarBody(baseResp.Body, resp.Body) {
			continue
		}
		return LogicFinding{
			Kind:             LogicIDOR,
			URL:              m.URL,
			Method:           method,
			Title:            "水平越权（IDOR）",
			Detail:           fmt.Sprintf("修改 %s 参数后，同一会话可访问到其他用户/对象的数据（响应回显不同数据），存在水平越权。", m.Param),
			Severity:         "high",
			StatusCode:       resp.StatusCode,
			Request:          formatLogicRequest(req),
			Response:         formatLogicResponse(resp),
			BaselineRequest:  formatLogicRequest(baseReq),
			BaselineResponse: formatLogicResponse(baseResp),
		}, true
	}
	return LogicFinding{}, false
}

// logicIDMutation 单个 ID mutation
type logicIDMutation struct {
	URL   string
	Param string
}

// logicIDMutations 生成多个 ID mutation 值
func logicIDMutations(u *url.URL) []logicIDMutation {
	out := []logicIDMutation{}
	// query 参数
	q := u.Query()
	for key, vals := range q {
		if logicIDParam.MatchString(key) && len(vals) > 0 {
			if n, err := strconv.Atoi(vals[0]); err == nil {
				for _, nv := range []int{n + 1, n - 1, 0, -1, n + 100, 999999} {
					if nv == n {
						continue
					}
					q.Set(key, strconv.Itoa(nv))
					nu := *u
					nu.RawQuery = q.Encode()
					out = append(out, logicIDMutation{URL: nu.String(), Param: key})
				}
				return out
			}
		}
	}
	// path 末段数字
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) > 0 {
		last := segs[len(segs)-1]
		if n, err := strconv.Atoi(last); err == nil {
			for _, nv := range []int{n + 1, n - 1, 0, -1, 999999} {
				if nv == n {
					continue
				}
				segs[len(segs)-1] = strconv.Itoa(nv)
				nu := *u
				nu.Path = "/" + strings.Join(segs, "/")
				out = append(out, logicIDMutation{URL: nu.String(), Param: "path:" + last})
			}
		}
	}
	return out
}

func probeVertical(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, opts LogicOptions) (LogicFinding, bool) {
	if opts.LowPrivCookie == "" && opts.LowPrivToken == "" {
		return LogicFinding{}, false
	}
	if !logicAdminPath.MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	req := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout}
	applyLogicAuth(&req, opts.LowPrivCookie, opts.LowPrivToken)
	resp := client.Do(ctx, req)
	if !looksLikeProtectedData(resp) {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind:       LogicVertical,
		URL:        ep.URL,
		Method:     method,
		Title:      "垂直越权",
		Detail:     "低权限会话访问管理端点仍返回管理数据，存在垂直越权（权限提升）。",
		Severity:   "high",
		StatusCode: resp.StatusCode,
		Request:    formatLogicRequest(req),
		Response:   formatLogicResponse(resp),
	}, true
}

// probeUpload 只上传无害 .txt 标记文件，验证未授权上传是否存在。绝不上传可执行载体。
func probeUpload(ctx context.Context, client *DeepClient, ep LogicEndpoint, opts LogicOptions) (LogicFinding, bool) {
	token := fmt.Sprintf("jw-logic-%d", rand.Int63())
	filename := token + ".txt" // 硬白名单：只 .txt
	content := "Jingwei logic-vuln harmless probe marker: " + token + "\nThis is a benign detection file, not a webshell.\n"
	boundary := "----JWLogicProbe" + strconv.FormatInt(rand.Int63(), 16)
	body := fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--%s--\r\n",
		boundary, filename, content, boundary)
	req := DeepRequest{
		Method:   http.MethodPost,
		URL:      ep.URL,
		Body:     body,
		BodyType: "raw",
		Headers:  map[string]string{"Content-Type": "multipart/form-data; boundary=" + boundary},
		Timeout:  opts.Timeout,
	}
	// 不带凭据：测未授权上传
	resp := client.Do(ctx, req)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return LogicFinding{}, false
	}
	// 响应需表明上传成功（而非登录页/错误/服务器失败）；排除含失败关键词的响应
	if logicLoginMarkers.MatchString(resp.Body) {
		return LogicFinding{}, false
	}
	rbody := decodeUnicode(resp.Body)
	if reAuthFailure.MatchString(rbody) || reServerFailure.MatchString(rbody) {
		return LogicFinding{}, false
	}
	// 成功模式：排除 "upload failed"/"invalid url" 等误报，要求明确成功指示
	if !regexp.MustCompile(`(?i)(successfully|uploaded\s+\w|上传成功|success.{0,20}\.(txt|png|jpg)|"[a-z0-9_\-./]+\.(txt|png|jpg)")`).MatchString(rbody) {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind:       LogicUpload,
		URL:        ep.URL,
		Method:     http.MethodPost,
		Title:      "未授权文件上传",
		Detail:     "不带凭据即可上传文件（本次仅上传无害 .txt 检测标记 " + filename + "，未上传任何可执行载体），存在未授权文件上传漏洞。",
		Severity:   "high",
		StatusCode: resp.StatusCode,
		Request:    formatLogicRequest(req),
		Response:   formatLogicResponse(resp),
	}, true
}

// similarBody 粗略判断两个响应体是否基本相同（去掉空白后比较前缀）。
func similarBody(a, b string) bool {
	na := strings.Join(strings.Fields(a), "")
	nb := strings.Join(strings.Fields(b), "")
	if len(na) > 2000 {
		na = na[:2000]
	}
	if len(nb) > 2000 {
		nb = nb[:2000]
	}
	return na == nb
}

func formatLogicRequest(req DeepRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", strings.ToUpper(req.Method), req.URL)
	for k, v := range req.Headers {
		fmt.Fprintf(&b, "%s: %s\n", k, v)
	}
	if len(req.Cookies) > 0 {
		fmt.Fprintf(&b, "Cookie: %s\n", strings.Join(req.Cookies, "; "))
	}
	if req.Body != "" {
		body := req.Body
		if len(body) > 1500 {
			body = body[:1500] + "...(truncated)"
		}
		fmt.Fprintf(&b, "\n%s\n", body)
	}
	return b.String()
}

func formatLogicResponse(resp DeepResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\n", resp.StatusCode)
	for k, vals := range resp.Headers {
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(vals, ", "))
	}
	body := resp.Body
	if len(body) > 2000 {
		body = body[:2000] + "...(truncated)"
	}
	fmt.Fprintf(&b, "\n%s\n", body)
	return b.String()
}
