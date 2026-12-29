package scanner

import (
	"net/http"
	"regexp"
	"strings"
)

// 逻辑漏洞判定的公共反误报闸门。所有“拿到数据/登录成功/执行成功”都必须过这些
// 结构化判据，不能只看一个 code、一个 Set-Cookie 或静态文件正文里的字段名。
var (
	reStaticContentType = regexp.MustCompile(`(?i)(javascript|ecmascript|text/css|image/|font/|woff|application/zip|application/pdf|audio/|video/)`)
	reSensitiveData     = regexp.MustCompile(`(?i)("(phone|mobile|email|idcard|id_card|password|passwd|pwd|token|secret|amount|balance|realname|username|account|orderId|order_id|bankcard|bank_card)"\s*:|手机号|身份证|银行卡|用户列表|会员列表|订单列表|账户余额|客户资料)`)
	reAuthFailure       = regexp.MustCompile(`(?i)(未认证|未登录|请先登录|权限不足|无权限|登录超时|登录访问超时|会话失效|用户名或密码错误|密码错误|用户不存在|无该.*用户|invalid credentials|unauthorized|forbidden|missing password|缺token|缺少.?token|"code"\s*:\s*"?(401|403)"?)`)
	reServerFailure     = regexp.MustCompile(`(?i)(服务器忙|系统未知异常|Internal system exception|SYS_ERROR|系统异常|请求失败|操作失败|登录失败|执行失败|"success"\s*:\s*false|"isOk"\s*:\s*false|"resultCode"\s*:\s*500|"code"\s*:\s*500)`)
	reNonNullToken      = regexp.MustCompile(`(?i)"(token|access_token|accessToken|jwt|session|sessionId|ticket)"\s*:\s*"([A-Za-z0-9_\-\.+/=]{4,})"`)
	reExplicitSuccess   = regexp.MustCompile(`(?i)("success"\s*:\s*true|"isOk"\s*:\s*true|"ok"\s*:\s*true|"authenticated"\s*:\s*true|登录成功|登陆成功)`)
)

func isStaticResponse(resp DeepResponse) bool {
	return reStaticContentType.MatchString(resp.Headers.Get("Content-Type"))
}

// looksLikeProtectedData 要求结构化响应里确有敏感/业务对象字段；公开新闻、门户首页、
// 静态资源和前端脚手架不算“受保护数据”。
func looksLikeProtectedData(resp DeepResponse) bool {
	if !looksLikeData(resp) || isStaticResponse(resp) || isFrontendHTML(resp) {
		return false
	}
	body := decodeUnicode(resp.Body)
	if reAuthFailure.MatchString(body) || reServerFailure.MatchString(body) {
		return false
	}
	return reSensitiveData.MatchString(body)
}

// logicLoginSucceeded 只有明确的登录成功证据才接受。Set-Cookie 本身常见于失败登录、
// 登出和验证码下发，不能作为成功依据；token:null 也不算令牌。
// 非会话 Cookie（first_page、XSRF-TOKEN、CSRF 等）不算登录成功。
func logicLoginSucceeded(resp DeepResponse) bool {
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return false
	}
	if resp.StatusCode == http.StatusNotFound {
		return false // 404 页面设 Cookie 不是登录成功
	}
	body := decodeUnicode(resp.Body)
	if reAuthFailure.MatchString(body) || reServerFailure.MatchString(body) {
		return false
	}
	if regexp.MustCompile(`(?i)"(token|access_token|accessToken|jwt|session|sessionId|ticket)"\s*:\s*null`).MatchString(body) {
		return false
	}
	if reNonNullToken.MatchString(body) || reExplicitSuccess.MatchString(body) {
		return true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.ToLower(resp.Headers.Get("Location"))
		if loc != "" && !regexp.MustCompile(`(?i)(login|signin|error|fail|logout)`).MatchString(loc) && sessionCookieFromResp(resp) != "" {
			return true
		}
	}
	// OAuth/单点登录也常用 JS 跳转而不是 302；目标必须是业务页且已建立会话。
	if sessionCookieFromResp(resp) != "" {
		m := regexp.MustCompile(`(?i)(?:window\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]`).FindStringSubmatch(body)
		if len(m) > 1 && !regexp.MustCompile(`(?i)(login|signin|error|fail|logout)`).MatchString(m[1]) {
			return true
		}
	}
	return false
}

// sessionCookieFromResp 提取会话 Cookie，排除非会话 Cookie（first_page、XSRF-TOKEN、CSRF 等）。
func sessionCookieFromResp(resp DeepResponse) string {
	for _, sc := range resp.Headers.Values("Set-Cookie") {
		name := strings.TrimSpace(strings.SplitN(sc, ";", 2)[0])
		name = strings.SplitN(name, "=", 2)[0]
		name = strings.ToLower(strings.TrimSpace(name))
		// 排除非会话 Cookie
		if regexp.MustCompile(`(?i)^(first_page|xsrf|csrf|csrf_token|_csrf|remember_web|locale|lang|theme|style|color|font|currency|timezone|country|region|city|pref|setting|config|ui_|ux_|bootstrap|analytics|tracking|pixel|utm_|ga_|fb_|gtm_)`).MatchString(name) {
			continue
		}
		// 会话 Cookie 通常是长随机字符串
		if regexp.MustCompile(`(?i)^(session|sess|sid|uid|user_id|token|jwt|auth|login|remember|connect|wordpress|wp_|laravel|flask|rails|express|phoenix|django|passport|connect.sid|ssid|jsessionid|PHPSESSID|asp\.net_sessionid|iplanet_directory_|rebelion|sat|satatus|satoken|access_token|refresh_token|id_token|bearer|auth_token|x-auth|x-csrf|x-session|x-sid|ssid|sso|saml|oauth|openid|cas|shiro|jwtid|sid$|uid$|token$|session$|sess$)`).MatchString(name) {
			return strings.SplitN(sc, ";", 2)[0]
		}
	}
	return ""
}

// authTokenFromBody 提取非空访问令牌，供链式请求做 Bearer 认证。
func authTokenFromBody(body string) string {
	m := reNonNullToken.FindStringSubmatch(decodeUnicode(body))
	if len(m) < 3 {
		return ""
	}
	return strings.TrimSpace(m[2])
}

// applyLogicAuth 给链式请求同时支持 Cookie 与 Bearer token。
func applyLogicAuth(req *DeepRequest, cookie, token string) {
	if cookie != "" {
		req.Cookies = []string{cookie}
	}
	if token != "" {
		if req.Headers == nil {
			req.Headers = map[string]string{}
		}
		req.Headers["Authorization"] = "Bearer " + token
	}
}
