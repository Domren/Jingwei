package scanner

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// JS 传参认证绕过（参考云端真实发现）：
// 从前端 JS 里提取接口传参（尤其鉴权相关参数）与硬编码值，再用「传空值」或
// 「传 JS 里的硬编码值」尝试绕过认证。云端原型：
//   - 中企动力 lowcode authCode 硬编码 RSA 公钥+可预测时间戳 → 离线伪造租户 token
//   - 奇门 sign 不参与哈希 → 任意伪造/空 sign 通过
//   - 前端可逆 AES 密钥 / 硬编码 OAuth state / 盐值硬编码在 JS
//   - 很多后端只校验「参数是否存在」不校验「是否有效」→ 传空即绕过
//
// 全部只读判定，证明存在性即可。

// 鉴权相关参数名（在 JS 的 query/object/axios params 里出现）。
var reJSAuthParamName = regexp.MustCompile(`(?i)["']?(sign|signature|token|access_token|accessToken|authCode|auth_code|authcode|ticket|nonce|state|salt|key|secret|appKey|app_key|appkey|appId|app_id|appid|appSecret|app_secret|timestamp|ts|code|authorization|auth|sessionKey|session_key|apikey|api_key|secretKey|secret_key|publicKey|public_key|encryptKey|aesKey|aes_key|iv)["']?\s*[:=]`)

// JS 里硬编码赋值给鉴权相关变量/键的值（var salt="..." / key:"..." / appId:"..."）。
var reJSHardcodedAuth = regexp.MustCompile(`(?i)["']?(sign|signature|token|access_token|accessToken|authCode|auth_code|authcode|ticket|nonce|state|salt|secret|appKey|app_key|appkey|appId|app_id|appid|appSecret|app_secret|secretKey|secret_key|apikey|api_key|aesKey|aes_key|encryptKey|iv|key)["']?\s*[:=]\s*["']([^"']{3,120})["']`)

// ExtractJSAuthParams 从 JS 提取鉴权相关参数名（去重）。
func ExtractJSAuthParams(jsText string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, m := range reJSAuthParamName.FindAllStringSubmatch(jsText, -1) {
		p := strings.ToLower(m[1])
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// ExtractJSHardcodedAuth 从 JS 提取硬编码的鉴权值（参数名→值），用于伪造认证。
func ExtractJSHardcodedAuth(jsText string) map[string]string {
	out := map[string]string{}
	for _, m := range reJSHardcodedAuth.FindAllStringSubmatch(jsText, -1) {
		key := strings.ToLower(m[1])
		val := m[2]
		// 排除明显占位/变量引用
		if isMaskedSecret(val) || strings.HasPrefix(val, "${") || strings.HasPrefix(val, "{{") {
			continue
		}
		if _, ok := out[key]; !ok {
			out[key] = val
		}
	}
	return out
}

// probeParamAuthBypass 对受保护端点注入 JS 提取的鉴权参数（空值/硬编码值）尝试绕过。
// base 为原始响应（401/403/签名错误等）。注入后若返回 200+数据/成功 → 认证绕过。
func probeParamAuthBypass(ctx context.Context, client *DeepClient, ep LogicEndpoint, base DeepResponse, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	// 只对「基线确实被拒」的端点试绕过：401/403/4xx，或登录/拒绝页，或鉴权错误体。
	// 基线已是 200（公开端点，如会话签发 /lowpriv 返回 ok:true）不算受保护，跳过以免误报。
	baseRejected := base.StatusCode == http.StatusUnauthorized || base.StatusCode == http.StatusForbidden ||
		(base.StatusCode >= 400 && base.StatusCode < 500) || looksLikeLoginOrDeny(base) ||
		regexp.MustCompile(`(?i)(签名错误|验签失败|unauthorized|forbidden|缺少|invalid (sign|token|auth)|认证失败|请先登录)`).MatchString(decodeUnicode(base.Body))
	if !baseRejected {
		return out
	}
	if len(opts.AuthParams) == 0 && len(opts.HardcodedAuth) == 0 {
		return out
	}
	u, err := url.Parse(ep.URL)
	if err != nil {
		return out
	}

	try := func(mutate func(q url.Values), desc string) {
		if ctx.Err() != nil {
			return
		}
		q := u.Query()
		mutate(q)
		nu := *u
		nu.RawQuery = q.Encode()
		req := DeepRequest{Method: "GET", URL: nu.String(), Timeout: opts.Timeout}
		if ep.Cookie != "" {
			req.Cookies = []string{ep.Cookie}
		}
		resp := client.Do(ctx, req)
		if resp.StatusCode != http.StatusOK {
			return
		}
		// 排除仍是拒绝/登录页
		if looksLikeLoginOrDeny(resp) {
			return
		}
		// 成功必须拿到真实受保护数据（避免把公开 ok:true 端点误判为绕过）
		if !looksLikeData(resp) {
			return
		}
		out = append(out, LogicFinding{
			Kind: LogicAuthBypass, URL: nu.String(), Method: "GET",
			Title:    "JS 传参认证绕过（" + desc + "）",
			Detail:   "原请求被拒（" + strconv.Itoa(base.StatusCode) + "），按前端 JS 提取的鉴权参数" + desc + "后返回 200 并拿到数据/成功，认证被绕过。",
			Severity: "high", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
			BaselineResponse: formatLogicResponse(base),
		})
	}

	// 1) 传空值：后端只校验参数存在不校验有效性
	if len(opts.AuthParams) > 0 {
		try(func(q url.Values) {
			for _, p := range opts.AuthParams {
				q.Set(p, "")
			}
		}, "传空值")
	}
	// 2) 传 JS 硬编码值：用前端泄露的密钥/盐值伪造
	if len(opts.HardcodedAuth) > 0 {
		try(func(q url.Values) {
			for p, v := range opts.HardcodedAuth {
				q.Set(p, v)
			}
		}, "传硬编码值")
	}
	return out
}
