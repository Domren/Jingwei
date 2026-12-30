package scanner

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// 逻辑漏洞判定的第二层闸门：解决 fix18 现场复核暴露的 7 处误报。
//
// 复核结论（2026-12-28，抽样 16 条高危，13 条误报）的两个根因：
//  1. 检测器只看 HTTP 状态码，不验证响应体是否真的包含所声称的敏感内容；
//  2. 普遍缺少「不带凭据 / 不带 payload」的基线对照。
//
// 这个文件提供的正是这两样东西：
//   - 内容证据判定（备份结构、SQL dump、云元数据、身份字段）
//   - 回显剥离与基线对照（蜜罐/占位服务、公开端点识别）

var (
	// SQL dump 结构标记：只有真的 dump 才会同时出现建表/插入这类语句。
	reSQLDumpMarker = regexp.MustCompile(`(?i)(CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|--\s*MySQL\s+dump|mysqldump|PRAGMA\s+foreign_keys|COPY\s+[a-z_"]+\s+FROM\s+stdin|sqlite_master)`)

	// 云元数据真实键。只认元数据服务返回的字段名，不认 IP 字面量——
	// 生产上 `169\.254\.169\.254` 命中的是蜜罐回显的请求 URL。
	reCloudMetaEvidence = regexp.MustCompile(`(?i)(ami-id|instance-id|instance-type|local-ipv4|public-ipv4|public-hostname|iam/security-credentials|computeMetadata|metadata\.google\.internal|/latest/meta-data/(?:ami-id|instance-id|hostname|local-ipv4)|subscriptionId|resourceGroupName|/metadata/instance)`)

	// 竞态探测里代表「状态真的变了」的字段。
	reStateValue = regexp.MustCompile(`(?i)"(balance|amount|stock|remain|remaining|orderId|order_id|serial|serialNo|seq|sequence|tradeNo|flowId|point|points|score|quantity|left)"\s*:\s*"?([A-Za-z0-9_\-]{1,64})"?`)

	// 密码重置页在匿名响应里直接下发的可用令牌。
	reResetTokenLeak = regexp.MustCompile(`(?i)"(resetToken|reset_token|resetCode|reset_code|token|code|verifyCode|verify_code|smsCode|sms_code|otp|captcha)"\s*:\s*"([A-Za-z0-9_\-]{6,64})"`)

	// 数据字段：值必须存在且非空。
	reDataFieldString = regexp.MustCompile(`(?i)"(id|user|userId|username|name|email|phone|mobile|token|account|password|order|orderId|amount|balance|realname|身份证|手机号)"\s*:\s*"([^"]{0,256})"`)
	reDataFieldNumber = regexp.MustCompile(`(?i)"(id|userId|orderId|order_id|amount|balance|total|size|count)"\s*:\s*(-?[0-9]+(?:\.[0-9]+)?)`)
	reDataFieldStruct = regexp.MustCompile(`(?i)"(data|list|rows|records|items|user|order|account|result)"\s*:\s*(\[\s*\{|\{\s*")`)
	reDataTableText   = regexp.MustCompile(`(?i)(<table|数据列表|用户列表|订单列表|订单信息|会员列表)`)

	// 占位值：拿到这些等于没拿到数据。
	// 刻意不含 admin/user/test/guest 这类词——它们是真实取值（默认管理员账号
	// 在渗透库里极常见），放进占位表会把真数据判成空值。
	rePlaceholderValue = regexp.MustCompile(`(?i)^(\s*|null|nil|none|undefined|n/?a|-{1,3}|0|0\.0+|false|空|无|未知|x{2,})$`)

	// phpinfo 真实暴露标记：要么是执行后的输出，要么是源码未解析直接返回。
	// 原签名含裸 `phpinfo`，会命中错误页/蜜罐里回显的请求路径。
	rePHPInfoSig = regexp.MustCompile(`(?is)PHP Version\s+\d+\.\d+.*(?:Configure Command|PHP Extensions|Loaded Configuration File|disable_functions|System\s*=>|<td>System</td>)`)
)

// logicHasDataField 判断响应体里是否确有「非空」的业务/身份字段值。
//
// 取代原先的 logicDataMarkers（只匹配 `"key"\s*:`，不看值）。生产上 4 条
// unauthorized_access 的响应体只有 {"username":""}，被判成「读到用户数据」。
// 现在要求键值成对且值非空、非占位。
func logicHasDataField(body string) bool {
	if reDataTableText.MatchString(body) {
		return true
	}
	if reDataFieldStruct.MatchString(body) {
		return true
	}
	for _, m := range reDataFieldString.FindAllStringSubmatch(body, -1) {
		if len(m) < 3 {
			continue
		}
		v := strings.TrimSpace(m[2])
		if v == "" || rePlaceholderValue.MatchString(v) {
			continue
		}
		// 单字符值（"1"、"-"）没有信息量，要求至少 2 个字符。
		if len([]rune(v)) < 2 {
			continue
		}
		return true
	}
	for _, m := range reDataFieldNumber.FindAllStringSubmatch(body, -1) {
		if len(m) < 3 {
			continue
		}
		v := strings.TrimSpace(m[2])
		if v == "" || rePlaceholderValue.MatchString(v) {
			continue
		}
		return true
	}
	return false
}

// isHTMLDocument 判断响应是否是 HTML 文档（不论是否带 <script>）。
//
// 与 isFrontendHTML 的区别：后者额外要求页面含 <script>，用于「这是不是前端
// 脚手架」的判断；但对「这个响应是不是配置文件/备份」来说，任何 HTML 文档都
// 不可能是配置或备份，必须一律排除。生产上 47.244.18.211/config.json 返回
// 「Site Under Constructions」占位页（无 <script>），被误报成配置文件暴露。
func isHTMLDocument(resp DeepResponse) bool {
	if strings.Contains(strings.ToLower(resp.Headers.Get("Content-Type")), "text/html") {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(resp.Body))
	return strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html")
}

// bodyEchoesRequestURL 识别「把请求 URL 原样回显」的蜜罐/占位服务。
//
// qiji.wang:6888 对任意路径都返回 `Yep, I totally found the page: <请求URL>`
// （text/plain 200）。任何「响应体里出现我们注入的载荷」判定都会中招——
// 它一家就制造了 backup_file_exposure 和 ssrf 两条 critical。
func bodyEchoesRequestURL(body, reqURL string) bool {
	if reqURL == "" || len(body) > 8192 {
		return false
	}
	b := strings.TrimSpace(body)
	if !strings.Contains(b, reqURL) {
		return false
	}
	rest := strings.ReplaceAll(b, reqURL, "")
	// 剥掉回显的 URL 后只剩固定模板文案 → 不是真的处理了这个请求。
	return len(strings.TrimSpace(rest)) < 64
}

// stripEchoedRequest 从响应体里剥掉被回显的请求 URL 与注入载荷，
// 避免「载荷出现在响应里」被当成「服务端真的请求了它」。
func stripEchoedRequest(body, reqURL, payload string) string {
	out := body
	cands := []string{reqURL, payload}
	if payload != "" {
		cands = append(cands, url.QueryEscape(payload), url.PathEscape(payload))
	}
	for _, s := range cands {
		if s == "" {
			continue
		}
		out = strings.ReplaceAll(out, s, " ")
	}
	return out
}

// baselineExplicitlyDenies 判断「不带凭据时端点明确拒绝访问」。
//
// 这是「认证绕过 / 越权」类判定的必要条件：端点本来就公开的话，
// 带什么凭据都能拿到数据，不构成任何绕过。生产上 jwt_vulnerability
// 就是这么误报的——带 alg:none token 与不带 token 响应字节数完全相同。
func baselineExplicitlyDenies(resp DeepResponse) bool {
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Headers.Get("Location")
		return logicLoginMarkers.MatchString(loc)
	}
	body := decodeUnicode(resp.Body)
	if reAuthFailure.MatchString(body) {
		return true
	}
	return looksLikeLoginOrDeny(resp)
}

// looksLikeBackupArtifact 从响应体证明「这真的是一份备份/压缩包」。
//
// 原实现只判断请求路径里含 backup/db.sql/dump，就对任何 200 + 非 HTML + ≥20 字节
// 的响应报 critical。生产上 3 条全是误报：响应分别是
// {"code":"401","msg":"登录访问超时！"}、蜜罐回显的请求 URL、
// 以及 {"State":-1,"Message":"给定关键字不在字典中。"}。
func looksLikeBackupArtifact(resp DeepResponse, body, reqURL string) (title, detail string, ok bool) {
	if bodyEchoesRequestURL(body, reqURL) {
		return "", "", false
	}
	ct := strings.ToLower(resp.Headers.Get("Content-Type"))
	// 压缩包认魔数，不认 Content-Type（很多站点把 .zip 当 text/plain 发）。
	if strings.HasPrefix(resp.Body, "PK\x03\x04") || strings.HasPrefix(resp.Body, "\x1f\x8b") {
		return "备份压缩包暴露", "备份压缩包（zip/tar.gz）未授权可下载，可直接拖库。", true
	}
	// SQL dump：必须出现建表/插入这类只有 dump 才有的结构，且不止一处。
	if hits := len(reSQLDumpMarker.FindAllStringIndex(body, -1)); hits >= 2 {
		return "数据库备份文件暴露", fmt.Sprintf(
			"数据库备份文件未授权可读，响应体含 %d 处 SQL dump 结构标记（建表/插入语句），泄露全部业务数据。", hits), true
	}
	// 其它：Content-Type 明确是二进制/归档下载且体积可观。
	if (strings.Contains(ct, "application/octet-stream") || strings.Contains(ct, "application/zip") ||
		strings.Contains(ct, "application/x-sql") || strings.Contains(ct, "application/sql")) && len(resp.Body) > 4096 {
		return "备份文件暴露", "备份文件未授权可下载（Content-Type 为二进制/归档类型，体积 " +
			fmt.Sprintf("%d", len(resp.Body)) + " 字节）。", true
	}
	return "", "", false
}

// jwtBypassProven 判定「带伪造 JWT 能拿到身份数据、而不带凭据拿不到」。
//
// 必须同时满足：
//  1. 带 token 的响应确实是身份/业务数据（字段值非空），不是登录页/错误信封/前端脚手架；
//  2. 不带凭据的基线被明确拒绝。
//
// 只满足 1 不满足 2 = 端点本来就公开，不构成绕过。
func jwtBypassProven(authed, baseline DeepResponse) bool {
	if authed.StatusCode != http.StatusOK || authed.Error != "" {
		return false
	}
	if looksLikeLoginOrDeny(authed) || isFrontendHTML(authed) || isStaticResponse(authed) {
		return false
	}
	body := decodeUnicode(authed.Body)
	if reAuthFailure.MatchString(body) || reServerFailure.MatchString(body) {
		return false
	}
	if !logicHasDataField(body) || !reSensitiveData.MatchString(body) {
		return false
	}
	return baselineExplicitlyDenies(baseline)
}

// ---- 通用错误页 / 公开站点页 / 文档示例（第二轮 500 资产误报治理）----

var (
	// 通用错误/占位页：站点对任意路径都返回 200 的「未找到 / 运行异常 / 系统错误」页面。
	reGenericErrorTitle = regexp.MustCompile(`(?i)<title[^>]*>[^<]{0,80}(未找到|找不到|运行异常|系统发生错误|系统错误|发生错误|访问出错|页面不存在|页面出错|出错|错误提示|error|not found|forbidden|exception|service unavailable|bad gateway)|页面地址[^<]{0,10}未找到|您访问的页面|the page you opened does not exist`)
	rePlaceholderPage   = regexp.MustCompile(`(?i)(Welcome to nginx|Test Page for the Nginx|IIS Windows Server|Apache2 .{0,20}Default Page|It works!|Site Under Construction|Welcome to tengine|Welcome to CentOS|Welcome to OpenResty|默认站点)`)
)

// looksLikeGenericErrorPage 判断响应是否是「通用错误页 / 默认占位页」。
// 这类页面常对任意路径返回 200，会让按状态码 + 路径词判定的暴露类探测全量误报
// （8.136.97.170:9001 的 /druid/index.html 与 /data/mysql_error_trace.inc 都返回
// 「运行异常，请联系管理员」，被分别报成了 Actuator 暴露与运行日志泄露）。
func looksLikeGenericErrorPage(body string) bool {
	if body == "" {
		return false
	}
	if reGenericErrorTitle.MatchString(body) {
		return true
	}
	return rePlaceholderPage.MatchString(body)
}

// stripRequestedPath 去掉响应里对请求路径/URL 的回显，避免把「回显了路径」当成
// 「命中了路径关键字」（错误页里的 /druid/index.html 会被裸 druid 正则命中）。
func stripRequestedPath(body, fullURL, path string) string {
	out := body
	for _, s := range []string{fullURL, path} {
		if len(s) < 4 {
			continue
		}
		out = strings.ReplaceAll(out, s, " ")
	}
	return out
}

// looksLikePublicSitePage 判断响应是否是公开网站门户页（导航/页脚/表单齐全）。
// 公开页面里的「银行卡」「手机号」等词只是导航文案，不构成未授权访问。
func looksLikePublicSitePage(body string) bool {
	low := strings.ToLower(body)
	if strings.Count(low, "<a ") >= 12 {
		return true
	}
	if strings.Count(low, "<input") >= 2 {
		return true
	}
	return regexp.MustCompile(`(?i)(版权所有|copyright|icp备|公网安备|<footer|class="[^"]*nav|nav-item|<nav\b)`).MatchString(body)
}

// looksLikeHTMLDataLeak 对 HTML 页面收紧未授权访问判定：必须不是门户页/表单页，
// 且页面里确有真实个人数据值（手机号/邮箱/身份证号），而不是导航文案或空输入框。
func looksLikeHTMLDataLeak(body string) bool {
	if looksLikePublicSitePage(body) {
		return false
	}
	return regexp.MustCompile(`(?:\b1[3-9]\d{9}\b|[\w.+-]+@[\w-]+\.[A-Za-z]{2,}|\b\d{17}[\dXx]\b)`).MatchString(body)
}
