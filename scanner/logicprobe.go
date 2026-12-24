package scanner

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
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
	URL    string
	Method string
	Params []string // 参数名（query/path/body），用于 IDOR 变形
	Cookie string   // 该端点已建立的会话（可空）
	Source string   // dictionary / robots / sitemap / page / js / dir
}

// LogicOptions 控制探测范围与节奏。
type LogicOptions struct {
	Concurrency   int
	Timeout       time.Duration
	Proxy         string
	MaxEndpoints  int
	LowPrivCookie string // 低权会话（垂直越权用）
	HighPrivCookie string // 高权会话（对照基线用）
	AllowUpload   bool   // 是否做未授权上传探测（默认开，仅无害文件）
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
}

// 受保护数据回显特征：拿到这些才算「访问到了数据」，而不是登录页/403 页。
// 只用结构化特征（JSON 字段键、数据表格、明确的数据列表），不用「用户信息/管理后台」
// 这类裸词——它们会命中前端页面的导航/JS 描述文案，把 HTML 脚手架误判成数据泄露。
var logicDataMarkers = regexp.MustCompile(`(?i)("(id|user|userId|username|name|email|phone|mobile|token|account|password|order|orderId|amount|balance|realname|身份证|手机号)"\s*:|<table|数据列表|用户列表|订单列表|订单信息|会员列表)`)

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
// 全程只读 + 无害上传，命中写端点直接跳过。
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
	logf("逻辑漏洞：开始探测 %d 个端点（并发 %d，只读+无害上传）", len(clean), opts.Concurrency)

	sem := make(chan struct{}, opts.Concurrency)
	var mu sync.Mutex
	findings := []LogicFinding{}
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
			if len(fs) > 0 {
				mu.Lock()
				findings = append(findings, fs...)
				mu.Unlock()
			}
		}(e)
	}
	wg.Wait()

	// 按 origin 做敏感信息泄露扫描（敏感文件 / API 文档 / 账号枚举），每站点一次。
	origins := map[string]bool{}
	loginURLs := map[string]bool{}
	for _, e := range clean {
		if o := probeOriginOf(e.URL); o != "" {
			origins[o] = true
		}
		if logicAuthPath.MatchString(e.URL) {
			loginURLs[e.URL] = true
		}
	}
	for o := range origins {
		if ctx.Err() != nil {
			break
		}
		sf := ProbeSensitiveFiles(ctx, client, o, opts)
		ad := ProbeAPIDocs(ctx, client, o, opts)
		mu.Lock()
		findings = append(findings, sf...)
		findings = append(findings, ad...)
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

	logf("逻辑漏洞：探测完成，证明存在 %d 条逻辑漏洞", len(findings))
	return findings
}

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
	if ep.Cookie != "" {
		baseReq.Cookies = []string{ep.Cookie}
	}
	base := client.Do(ctx, baseReq)

	// 1) 未授权访问：去掉所有凭据请求，若仍拿到受保护数据 → 命中。
	if f, ok := probeUnauthorized(ctx, client, ep, method, base, opts); ok {
		out = append(out, f)
	}

	// 1b) 未授权令牌/任意用户登录：认证端点无凭据即签发令牌/会话 → 命中。
	if f, ok := probeBrokenAuth(ctx, client, ep, method, opts); ok {
		out = append(out, f)
	}

	// 2) 认证绕过：路径归一化变形（仅对疑似受保护端点）。
	if f, ok := probeAuthBypass(ctx, client, ep, method, base, opts); ok {
		out = append(out, f)
	}

	// 3) 水平越权 IDOR：变形数字 id 参数。
	if f, ok := probeIDOR(ctx, client, ep, method, base, opts); ok {
		out = append(out, f)
	}

	// 4) 垂直越权：低权会话访问管理端点。
	if f, ok := probeVertical(ctx, client, ep, method, opts); ok {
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
	if reason, ok := DetectDefacement(base); ok {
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
	if regexp.MustCompile(`(?i)(ListBucketResult|ListAllMyBucketsResult|<Contents>|<CommonPrefixes>)`).MatchString(base.Body) &&
		regexp.MustCompile(`(?i)(<Key>|<Name>|<Prefix>)`).MatchString(base.Body) {
		out = append(out, LogicFinding{
			Kind: LogicObjectStorage, URL: ep.URL, Method: method, Title: "对象存储桶匿名可列举",
			Detail: "端点匿名返回 ListBucket 结果，泄露桶名与对象目录，可进一步匿名下载业务附件。",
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
	if resp.StatusCode != http.StatusOK {
		return false
	}
	// 前端 HTML 页面（带脚本、无数据表格）不是数据接口，排除以免把首页误判成泄露。
	if isFrontendHTML(resp) {
		return false
	}
	body := decodeUnicode(resp.Body)
	if logicLoginMarkers.MatchString(body) && !logicDataMarkers.MatchString(body) {
		return false
	}
	return logicDataMarkers.MatchString(body)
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
	return logicLoginMarkers.MatchString(body) && !logicDataMarkers.MatchString(body)
}

func probeUnauthorized(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	// 认证类端点（登录/注册/发令牌）本就公开，不算未授权访问。
	if logicAuthPath.MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	// 无凭据请求
	req := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	if !looksLikeData(resp) {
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
	// 无凭据请求（GET 或 POST 空体）
	req := DeepRequest{Method: method, URL: ep.URL, Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return LogicFinding{}, false
	}
	// 响应需含令牌/会话签发特征
	hasToken := logicTokenMarkers.MatchString(resp.Body)
	hasCookie := resp.Headers.Get("Set-Cookie") != ""
	if !hasToken && !hasCookie {
		return LogicFinding{}, false
	}
	// 若响应明确要求密码/凭据错误，则不是未授权签发
	if regexp.MustCompile(`(?i)(password (required|incorrect|wrong)|密码错误|凭据无效|invalid credentials|missing password)`).MatchString(resp.Body) {
		return LogicFinding{}, false
	}
	detail := "认证端点不带任何凭据即签发会话/令牌，存在未授权令牌获取（任意用户登录）漏洞。"
	if hasCookie {
		detail += " 响应直接下发会话 Cookie。"
	}
	return LogicFinding{
		Kind:       LogicBrokenAuth,
		URL:        ep.URL,
		Method:     method,
		Title:      "未授权令牌获取 / 任意用户登录",
		Detail:     detail,
		Severity:   "high",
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
		if looksLikeData(resp) {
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
	return LogicFinding{}, false
}

// logicPathVariants 生成常见的路径归一化绕过变形。
func logicPathVariants(path string) []string {
	clean := strings.TrimSuffix(path, "/")
	if clean == "" {
		clean = path
	}
	return []string{
		"/" + clean,          // 双斜杠
		"/./" + clean,        // /./
		clean + "/",          // 尾斜杠
		clean + "/.",         // 尾 /.
		clean + ";.js",       // 分号伪静态
		clean + "%20",        // 尾空格
		clean + "..;/",       // Tomcat ..;/
		"/%2e/" + clean,      // 编码点
		strings.ToUpper(clean), // 大小写
	}
}

func probeIDOR(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	// 会话来源：端点自带会话，或编排层取得的高权会话（HighPrivCookie）。
	sessCookie := ep.Cookie
	if sessCookie == "" {
		sessCookie = opts.HighPrivCookie
	}
	if sessCookie == "" {
		return LogicFinding{}, false // 无会话无法判定越权
	}
	u, err := url.Parse(ep.URL)
	if err != nil {
		return LogicFinding{}, false
	}
	// 找数字 id 参数（query 或 path 末段）
	mutated, paramName, ok := logicMutateID(u)
	if !ok {
		return LogicFinding{}, false
	}
	// 带会话取原 id 基线（端点基线可能无会话被拒，这里用会话重取以证明"同会话换 id 拿他人数据"）。
	baseReq := DeepRequest{Method: method, URL: ep.URL, Cookies: []string{sessCookie}, Timeout: opts.Timeout}
	baseResp := client.Do(ctx, baseReq)
	req := DeepRequest{Method: method, URL: mutated, Cookies: []string{sessCookie}, Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	if !looksLikeData(resp) {
		return LogicFinding{}, false
	}
	// 与原 id 响应不同（拿到他人数据）才算越权；完全相同可能是公开数据。
	if similarBody(baseResp.Body, resp.Body) {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind:             LogicIDOR,
		URL:              mutated,
		Method:           method,
		Title:            "水平越权（IDOR）",
		Detail:           fmt.Sprintf("修改 %s 参数后，同一会话可访问到其他用户/对象的数据（响应回显不同数据），存在水平越权。", paramName),
		Severity:         "high",
		StatusCode:       resp.StatusCode,
		Request:          formatLogicRequest(req),
		Response:         formatLogicResponse(resp),
		BaselineRequest:  formatLogicRequest(baseReq),
		BaselineResponse: formatLogicResponse(baseResp),
	}, true
}

// logicMutateID 把 URL 里的数字 id 参数改成相邻值，返回变形 URL 与参数名。
func logicMutateID(u *url.URL) (string, string, bool) {
	// query 参数
	q := u.Query()
	for key, vals := range q {
		if logicIDParam.MatchString(key) && len(vals) > 0 {
			if n, err := strconv.Atoi(vals[0]); err == nil {
				nv := n + 1
				if n > 1 {
					nv = n - 1
				}
				q.Set(key, strconv.Itoa(nv))
				nu := *u
				nu.RawQuery = q.Encode()
				return nu.String(), key, true
			}
		}
	}
	// path 末段数字
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) > 0 {
		last := segs[len(segs)-1]
		if n, err := strconv.Atoi(last); err == nil {
			nv := n + 1
			if n > 1 {
				nv = n - 1
			}
			segs[len(segs)-1] = strconv.Itoa(nv)
			nu := *u
			nu.Path = "/" + strings.Join(segs, "/")
			return nu.String(), "path:" + last, true
		}
	}
	return "", "", false
}

func probeVertical(ctx context.Context, client *DeepClient, ep LogicEndpoint, method string, opts LogicOptions) (LogicFinding, bool) {
	if opts.LowPrivCookie == "" {
		return LogicFinding{}, false
	}
	if !logicAdminPath.MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	req := DeepRequest{Method: method, URL: ep.URL, Cookies: []string{opts.LowPrivCookie}, Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	if !looksLikeData(resp) {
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
	// 响应需表明上传成功（而非登录页/错误）
	if logicLoginMarkers.MatchString(resp.Body) {
		return LogicFinding{}, false
	}
	if !regexp.MustCompile(`(?i)(success|uploaded|upload|文件|成功|url|path|filename|"[a-z0-9_\-./]+\.(txt|png|jpg)")`).MatchString(resp.Body) {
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
