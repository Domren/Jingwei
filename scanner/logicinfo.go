package scanner

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// 逻辑漏洞扩展规则集——全面参考精卫云端真实发现提炼：
//   - 凭据明文泄露 → 登录接管链（云端 #1851/#1858/#1855：管理员列表明文回显口令，可直接登录）
//   - 敏感信息泄露（#1893/#1892/#1871/#1789：ThinkPHP/ASP.NET 调试页、Traceback、phpinfo、源码）
//   - 敏感文件暴露（#1786：.git/.env/备份/源码目录）
//   - 硬编码密钥（#1785/#1777：JS 里 OSS AccessKey、API Secret、私钥）
//   - API 文档未授权（#1781：Swagger/Knife4j）
//   - 账号枚举（#1894/#1885/#1774：登录错误差分、WordPress REST 用户枚举）
//   - 验证码缺陷（#1907：验证码答案明文下发 Cookie/响应）
//
// 全部只读判定，证明存在性即可；凭据登录链只做登录验证（取会话），不做任何破坏性操作。

// 扩展逻辑漏洞类别。
const (
	LogicCredLeak        = "credential_leak"   // 凭据明文泄露
	LogicCredLogin       = "credential_login"  // 泄露凭据登录接管
	LogicInfoLeak        = "info_leak"         // 敏感信息泄露（调试/报错/源码/phpinfo）
	LogicSensitiveFile   = "sensitive_file"    // 敏感文件暴露（.git/.env/备份）
	LogicHardcodedSecret = "hardcoded_secret"  // 硬编码密钥/凭据
	LogicAPIDocs         = "api_docs_exposure" // API 文档未授权
	LogicUserEnum        = "user_enumeration"  // 账号枚举
	LogicCaptchaWeak     = "captcha_weakness"  // 验证码缺陷
)

// reUnicodeEscape 匹配 JSON 里的 \uXXXX 转义。
var reUnicodeEscape = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// decodeUnicode 把 \uXXXX 转义还原为字符，供中文特征匹配。
// JSON 响应（如 Flask jsonify）常把中文转义，不解码会漏判账号枚举/信息泄露等。
func decodeUnicode(s string) string {
	return reUnicodeEscape.ReplaceAllStringFunc(s, func(m string) string {
		var r rune
		fmt.Sscanf(m[2:], "%x", &r)
		return string(r)
	})
}

// ---- 敏感信息泄露特征（调试页/报错/源码/phpinfo）----
var (
	// 绝对路径泄露（Unix/Windows web 根）
	reAbsPath = regexp.MustCompile(`(/www/wwwroot/|/var/www/|/home/wwwroot/|/usr/share/nginx|/webHome/|[A-Z]:\\(?:wwwroot|inetpub|www|htdocs)|DOCUMENT_ROOT\]?\s*[=>]+\s*/|[a-z]:\\[^<\s]+\.(php|aspx|cs))`)
	// 调试/堆栈特征
	reDebugStack = regexp.MustCompile(`(?i)(Traceback \(most recent call last\)|Fatal error:|Uncaught (Exception|Error)|Stack trace:|ThinkPHP.*调试|thinkphp.*exception|customErrors|ASP\.NET.*错误|Whoops!|exception '.*' with message|at /.*\.php line \d|PDOException|SQLSTATE\[)`)
	// phpinfo 特征
	rePHPInfo = regexp.MustCompile(`(?i)(phpinfo\(\)|PHP Version|PHP Credits|Configure Command|SERVER\["DOCUMENT_ROOT"\]|php\.ini|Loaded Configuration File)`)
	// 源码泄露特征（响应里出现未执行的 PHP/ASP 源码标签）
	reSourceLeak = regexp.MustCompile(`(?i)(<\?php\s|<\?=\s|<%\s*(eval|execute|request|response|dim|set)|require_once\s*\(|include\s*\(\s*['"]\$)`)
)

// DetectInfoLeak 判断响应是否泄露敏感信息（调试/报错/源码/phpinfo）。需强特征组合，避免误报。
func DetectInfoLeak(resp DeepResponse) (string, bool) {
	body := decodeUnicode(resp.Body)
	if len(body) < 40 {
		return "", false
	}
	// phpinfo：命中 phpinfo 签名 + PHP Version
	if rePHPInfo.MatchString(body) && strings.Contains(body, "PHP Version") {
		return "phpinfo() 页面未授权暴露，泄露 PHP 配置/绝对路径/服务器环境", true
	}
	// 调试堆栈 + 绝对路径
	if reDebugStack.MatchString(body) && reAbsPath.MatchString(body) {
		return "调试/异常页未关闭，泄露源码/绝对路径/服务器环境（生产 debug 开启）", true
	}
	// 源码泄露：响应直接含未执行的服务端源码
	if reSourceLeak.MatchString(body) && (resp.StatusCode == 200) {
		ct := strings.ToLower(resp.Headers.Get("Content-Type"))
		if strings.Contains(ct, "text/plain") || strings.Contains(ct, "text/html") || strings.Contains(ct, "octet-stream") {
			return "服务端源码未执行直接返回，泄露业务逻辑/包含路径", true
		}
	}
	return "", false
}

// ---- 凭据明文泄露特征 ----
// 响应 JSON 里 password/passwd/pwd/secret 等字段带真实值（非空、非掩码）。
var reCredField = regexp.MustCompile(`(?i)"(password|passwd|pwd|pass|user_pass|userpass|secret|accessKeySecret|access_key_secret|private_key|privateKey|api_secret|apiSecret|token|access_token|accessToken)"\s*:\s*"([^"]{3,})"`)

// DetectCredLeak 判断响应是否明文泄露凭据。返回泄露的字段与值（脱敏展示）。
func DetectCredLeak(resp DeepResponse) (field, value string, ok bool) {
	if resp.StatusCode != 200 {
		return "", "", false
	}
	// 只在数据型响应里找，排除登录页、前端脚手架及 JS/CSS 静态库正文。
	if isFrontendHTML(resp) || isStaticResponse(resp) || reAuthFailure.MatchString(resp.Body) {
		return "", "", false
	}
	for _, m := range reCredField.FindAllStringSubmatch(resp.Body, -1) {
		val := m[2]
		// 排除掩码/占位/空值
		if isMaskedSecret(val) {
			continue
		}
		return m[1], val, true
	}
	return "", "", false
}

func isMaskedSecret(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	// 全是 * / x / 占位符
	if regexp.MustCompile(`^[\*xX•·]+$`).MatchString(v) {
		return true
	}
	low := strings.ToLower(v)
	for _, ph := range []string{"null", "none", "undefined", "password", "******", "your_", "changeme", "placeholder", "example", "${", "{{"} {
		if low == ph || strings.HasPrefix(low, ph) {
			return true
		}
	}
	return false
}

// ---- 硬编码密钥特征（JS/响应里的云凭据/私钥/API Key）----
var reHardcodedSecret = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`LTAI[A-Za-z0-9]{12,20}`), "阿里云 AccessKeyId"},
	{regexp.MustCompile(`(?i)(accessKeySecret|access_key_secret|accesskeysecret)["']?\s*[:=]\s*["'][A-Za-z0-9]{20,}["']`), "阿里云 AccessKeySecret"},
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS AccessKeyId"},
	// 必须同时有 BEGIN、至少一段 base64 正文和 END；JSEncrypt 等库里的
	// “PRIVATE KEY”解析常量不等于泄露了一把真实私钥。
	{regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\s]{40,}-----END (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`), "私钥"},
	{regexp.MustCompile(`(?i)(api[_-]?key|apikey|api[_-]?secret|app[_-]?secret|appsecret)["']?\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']`), "API Key/Secret"},
	{regexp.MustCompile(`(?i)(aMapSecret|amap_secret|sentry[_-]?dsn|oss[_-]?secret)["']?\s*[:=]\s*["'][^"']{8,}["']`), "第三方平台密钥"},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), "硬编码 JWT"},
}

// DetectHardcodedSecret 从 JS/文本里找硬编码密钥。
func DetectHardcodedSecret(text string) (string, bool) {
	for _, s := range reHardcodedSecret {
		if m := s.re.FindString(text); m != "" {
			return s.desc + "（" + maskSecret(m) + "）", true
		}
	}
	return "", false
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return s[:2] + "***"
	}
	return s[:4] + "***" + s[len(s)-3:]
}

// ---- 敏感文件暴露 ----
// 敏感文件路径 → 内容签名（命中签名才算真实暴露，避免软 404 误报）。
var logicSensitiveFiles = []struct {
	path string
	sig  *regexp.Regexp
	desc string
}{
	// Git 仓库暴露（.git/config、.git/HEAD）单独可读只说明目录没封好，
	// 没有账号口令/令牌等敏感内容不算漏洞（61.169.129.68 的 config 只有 [core]、HEAD 只有 ref）；
	// 具体收口在 ProbeSensitiveFiles 里按 SensitiveLeakEvidence 判定。
	{"/.git/config", regexp.MustCompile(`(?i)\[(core|remote|branch)`), "Git 仓库配置暴露"},
	{"/.git/HEAD", regexp.MustCompile(`ref:\s*refs/`), "Git HEAD 暴露"},
	{"/.svn/entries", regexp.MustCompile(`(?m)^(?:8|10|12)\r?\n\r?\n(?:dir|file)\r?\n\d+`), "SVN 仓库暴露"},
	{"/.env", regexp.MustCompile(`(?i)(DB_|APP_KEY|SECRET|PASSWORD|API_KEY|MAIL_)\s*=`), "环境配置 .env 暴露"},
	{"/.env.production", regexp.MustCompile(`(?i)(SECRET|KEY|PASSWORD|TOKEN)\s*=`), "生产环境配置暴露"},
	// web.config 只有含连接串/口令/密钥才算暴露；仅 mimeMap/rewrite 的静态配置无实际危害。
	{"/web.config", regexp.MustCompile(`(?is)<configuration.*?(?:<connectionStrings[^>]*>.*?(?:connectionString|data\s*source|user\s*id|password|pwd)|<appSettings[^>]*>.*?<add\s+key="[^"]*(?:pass|secret|token|key|conn))`), "ASP.NET web.config 暴露"},
	// 依赖清单本身是公开开发文件，只有其中夹带凭据/令牌才构成泄露。
	{"/composer.json", regexp.MustCompile(`(?i)"(auth|http-basic|password|token|api[_-]?key|secret)"\s*:`), "composer.json 含凭据"},
	{"/package.json", regexp.MustCompile(`(?i)"(password|token|api[_-]?key|secret|_authToken)"\s*:`), "package.json 含凭据"},
	{"/.DS_Store", regexp.MustCompile(`Bud1|\x00\x00\x00\x01Bud`), "DS_Store 目录列表暴露"},
	{"/backup.sql", regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|mysqldump)`), "数据库备份暴露"},
	{"/dump.sql", regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO)`), "数据库 dump 暴露"},
	{"/www.zip", nil, "整站压缩包暴露"},
	{"/backup.zip", nil, "备份压缩包暴露"},
	{"/.idea/workspace.xml", regexp.MustCompile(`(?i)<project|<component`), "IDE 配置暴露"},
	{"/phpinfo.php", rePHPInfoSig, "phpinfo 探针暴露"},
	{"/test.php", rePHPInfoSig, "phpinfo 探针暴露"},
}

// ProbeSensitiveFiles 对 origin 探测常见敏感文件，返回真实暴露的发现。
func ProbeSensitiveFiles(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	for _, sf := range logicSensitiveFiles {
		if ctx.Err() != nil {
			break
		}
		u := origin + sf.path
		req := DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout}
		resp := client.Do(ctx, req)
		if resp.StatusCode != 200 || resp.Error != "" || len(resp.Body) < 8 {
			continue
		}
		// 配置文件/仓库元数据不可能是 HTML 文档（站点常把任意路径重写到 SVG/占位页）；
		// phpinfo 例外：真实执行输出本身就是 HTML，靠严格签名与长度把关。
		isPHPInfo := strings.HasSuffix(sf.path, "phpinfo.php") || strings.HasSuffix(sf.path, "test.php")
		if isHTMLDocument(resp) && !isPHPInfo {
			continue
		}
		// phpinfo 必须是**执行后**的完整输出，25 字节未解析的 `<?php phpinfo(); ?>` 源码无危害。
		if (strings.HasSuffix(sf.path, "phpinfo.php") || strings.HasSuffix(sf.path, "test.php")) && len(resp.Body) < 100 {
			continue
		}
		// 软 404 / 登录页排除
		if isFrontendHTML(resp) || looksLikeLoginOrDeny(resp) {
			continue
		}
		// 蜜罐/占位服务把完整请求 URL 回显回来，签名里凡是含 `https?://`、裸
		// `phpinfo` 这类宽泛词的全部会命中（生产上 qiji.wang:6888 就是这么报出
		// .svn/entries 与 phpinfo 两条的）。先过回显闸门。
		if bodyEchoesRequestURL(resp.Body, u) {
			continue
		}
		if sf.sig != nil && !sf.sig.MatchString(resp.Body) {
			continue
		}
		// 压缩包必须看魔数与体积：47.110.149.139 的 www.zip/backup.zip 返回的是
		// 13 字节 "Hello, World!"（Content-Type 却写成 application/zip），只看类型必然误报。
		if sf.sig == nil {
			magic := strings.HasPrefix(resp.Body, "PK\x03\x04") || strings.HasPrefix(resp.Body, "PK\x05\x06") ||
				strings.HasPrefix(resp.Body, "\x1f\x8b") || strings.HasPrefix(resp.Body, "BZh")
			if !magic || len(resp.Body) < 64 {
				continue
			}
		}
		detail := sf.desc + "，未授权即可读取，可能进一步还原源码/凭据。"
		// 2026-12-31 口径：Git 仓库暴露只有内容里真的含账号口令/令牌/公民信息才算漏洞；
		// 只有 [core]/[branch]/HEAD ref 等仓库元数据、没有敏感信息的，不算。
		if sf.path == "/.git/config" || sf.path == "/.git/HEAD" {
			ev, ok := SensitiveLeakEvidence(resp.Body)
			if !ok {
				continue
			}
			detail = sf.desc + "且泄露敏感信息：" + ev + "。"
		}
		out = append(out, LogicFinding{
			Kind: LogicSensitiveFile, URL: u, Method: "GET",
			Title: sf.desc, Detail: detail,
			Severity: "high", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
		})
	}
	return out
}

// ---- API 文档未授权 ----
var logicAPIDocsPaths = []string{
	"/swagger-ui.html", "/swagger-ui/index.html", "/v2/api-docs", "/v3/api-docs",
	"/swagger-resources", "/doc.html", "/openapi.json", "/api-docs", "/knife4j",
	"/docs", "/redoc", "/graphql", "/graphiql",
}

// ---- 账号枚举 ----
var (
	reScriptTags   = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	reUserNotExist = regexp.MustCompile(`(?i)(账号不存在|用户不存在|账户不存在|用户名不存在|user (does not exist|not found)|no such user|unknown (user|account)|customer.*不存在|该账号未注册|account.*not.*exist)`)
	rePassWrong    = regexp.MustCompile(`(?i)(密码错误|口令错误|密码不正确|password (incorrect|wrong|invalid)|invalid password|incorrect password|认证失败|登录失败)`)
)

// ProbeUserEnum 对登录端点做账号枚举差分：不存在账号 vs 存在账号的错误信息不同。
func ProbeUserEnum(ctx context.Context, client *DeepClient, loginURL string, opts LogicOptions) (LogicFinding, bool) {
	if !logicAuthPath.MatchString(loginURL) {
		return LogicFinding{}, false
	}
	post := func(user string) DeepResponse {
		body := "username=" + url.QueryEscape(user) + "&password=WrongPass123"
		return client.Do(ctx, DeepRequest{
			Method: "POST", URL: loginURL, Body: body, BodyType: "form", Timeout: opts.Timeout,
		})
	}
	rNotExist := post("zzzz_not_exist_9999")
	rExist := post("admin")
	// 剔除页面里静态 JS 同时写死两种提示文案的情况（整页响应完全相同）。
	if similarBody(rNotExist.Body, rExist.Body) {
		return LogicFinding{}, false
	}
	a := decodeUnicode(reScriptTags.ReplaceAllString(rNotExist.Body, " "))
	b := decodeUnicode(reScriptTags.ReplaceAllString(rExist.Body, " "))
	// 差分：一个说账号不存在，另一个说密码错误（证明 admin 真实存在）；
	// 若两份响应都同时含两种提示，说明只是静态模板，不是服务端差分。
	if reUserNotExist.MatchString(a) && reUserNotExist.MatchString(b) &&
		rePassWrong.MatchString(a) && rePassWrong.MatchString(b) {
		return LogicFinding{}, false
	}
	enum := (reUserNotExist.MatchString(a) && rePassWrong.MatchString(b)) ||
		(reUserNotExist.MatchString(b) && rePassWrong.MatchString(a))
	if !enum {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind: LogicUserEnum, URL: loginURL, Method: "POST",
		Title: "账号枚举", Detail: "登录接口对「账号不存在」与「密码错误」返回不同提示，可枚举有效账号（如 admin）。",
		Severity: "medium", StatusCode: rExist.StatusCode,
		Request:          formatLogicRequest(DeepRequest{Method: "POST", URL: loginURL, Body: "username=admin&password=WrongPass123"}),
		Response:         formatLogicResponse(rExist),
		BaselineResponse: formatLogicResponse(rNotExist),
	}, true
}

// ---- 验证码缺陷 ----
var reCaptchaAnswer = regexp.MustCompile(`(?i)(verifycode|captcha|checkcode|validatecode|yzm|code)["']?\s*[:=]\s*["']?([A-Za-z0-9]{4,6})`)

// DetectCaptchaWeak 判断验证码接口是否明文下发答案（Cookie 或响应体）。
func DetectCaptchaWeak(resp DeepResponse) (string, bool) {
	// Set-Cookie 里直接带验证码答案
	for _, c := range resp.Headers.Values("Set-Cookie") {
		if m := reCaptchaAnswer.FindStringSubmatch(c); m != nil {
			return "验证码答案明文下发到 Cookie（" + m[1] + "=" + m[2] + "），无需识别图片", true
		}
	}
	// 响应体 JSON 里带验证码答案
	if m := reCaptchaAnswer.FindStringSubmatch(resp.Body); m != nil {
		if regexp.MustCompile(`(?i)"(code|captcha|verifycode|answer)"\s*:\s*"`).MatchString(resp.Body) {
			return "验证码答案明文出现在响应体（" + m[1] + "=" + m[2] + "）", true
		}
	}
	return "", false
}

// ---- 凭据泄露 → 登录接管链 ----
// ProbeCredLogin 用泄露的凭据尝试登录，确认能否接管（只取会话，不做破坏操作）。
func ProbeCredLogin(ctx context.Context, client *DeepClient, loginURL, username, password string, opts LogicOptions) (LogicFinding, bool) {
	if username == "" || password == "" {
		return LogicFinding{}, false
	}
	body := "username=" + url.QueryEscape(username) + "&password=" + url.QueryEscape(password)
	req := DeepRequest{Method: "POST", URL: loginURL, Body: body, BodyType: "form", Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	// 登录成功特征：过正向闸门 + 错误凭据负对照（排除 catch-all 网关）。
	control, controlOK := loginNegativeControl(ctx, client, loginURL, opts)
	if controlOK {
		return LogicFinding{}, false
	}
	if !loginProofIsReal(resp, control) {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind: LogicCredLogin, URL: loginURL, Method: "POST",
		Title: "泄露凭据登录接管", Detail: fmt.Sprintf("用泄露的凭据 %s/%s 成功登录并取得会话，确认可接管（明文泄露升级为可复用登录凭据）。", username, maskSecret(password)),
		Severity: "critical", StatusCode: resp.StatusCode,
		Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
	}, true
}
