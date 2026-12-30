package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// 逻辑漏洞链式检测：单点命中不是终点。注册/账号创建/登录绕过/泄露凭据取得会话后，
// 自动把会话传播到同源接口，继续验证水平越权、垂直越权和认证数据 CORS 读取。
// 只使用带 jw_probe 标记的测试账号；不修改、删除既有业务数据。

type logicChainSession struct {
	cookie string
	token  string
	source string
	low    bool
}

func findingSession(f LogicFinding) (string, string) {
	cookie := f.SessionCookie
	if cookie == "" {
		var parts []string
		for _, m := range regexp.MustCompile(`(?im)^Set-Cookie:\s*([^\n]+)`).FindAllStringSubmatch(f.Response, -1) {
			if len(m) > 1 {
				kv := strings.TrimSpace(strings.SplitN(m[1], ";", 2)[0])
				if strings.Contains(kv, "=") {
					parts = append(parts, kv)
				}
			}
		}
		cookie = strings.Join(parts, "; ")
	}
	token := f.AuthToken
	if token == "" {
		token = authTokenFromBody(f.Response)
	}
	return cookie, token
}

func chainLoginCandidates(origin string, endpoints []LogicEndpoint) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, ep := range endpoints {
		if probeOriginOf(ep.URL) == origin && logicAuthPath.MatchString(ep.URL) &&
			!regexp.MustCompile(`(?i)(logout|register|signup|captcha|send-code)`).MatchString(ep.URL) {
			seen[ep.URL] = true
			out = append(out, ep.URL)
		}
	}
	for _, u := range logicLoginCandidates(origin + "/") {
		if !seen[u] {
			out = append(out, u)
		}
	}
	return out
}

// loginChainTestAccount 用刚创建的测试账号尝试登录，分别覆盖 JSON 与表单两种常见形态。
func loginChainTestAccount(ctx context.Context, client *DeepClient, origin, username, password string, endpoints []LogicEndpoint, opts LogicOptions) (logicChainSession, LogicFinding, bool) {
	for _, loginURL := range chainLoginCandidates(origin, endpoints) {
		control, controlOK := loginNegativeControl(ctx, client, loginURL, opts)
		if controlOK {
			continue
		}
		bodies := []struct{ body, typ string }{
			{fmt.Sprintf(`{"username":%q,"password":%q}`, username, password), "json"},
			{"username=" + url.QueryEscape(username) + "&password=" + url.QueryEscape(password), "form"},
			{fmt.Sprintf(`{"account":%q,"password":%q}`, username, password), "json"},
		}
		for _, b := range bodies {
			if ctx.Err() != nil {
				break
			}
			req := DeepRequest{Method: "POST", URL: loginURL, Body: b.body, BodyType: b.typ, Timeout: opts.Timeout}
			resp := client.Do(ctx, req)
			cookie, token := cookiesFromResp(resp), authTokenFromBody(resp.Body)
			if loginProofIsReal(resp, control) && (cookie != "" || token != "") {
				f := LogicFinding{
					Kind: LogicCredLogin, URL: loginURL, Method: "POST",
					Title: "测试账号登录成功", Detail: "使用刚创建的 jw_probe 测试账号成功登录并取得会话，账号创建到登录的链路成立。",
					Severity: "high", StatusCode: resp.StatusCode,
					Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
					SessionCookie: cookie, AuthToken: token,
				}
				return logicChainSession{cookie: cookie, token: token, source: "测试账号登录", low: true}, f, true
			}
		}
	}
	return logicChainSession{}, LogicFinding{}, false
}

func runLogicChains(ctx context.Context, client *DeepClient, endpoints []LogicEndpoint, initial []LogicFinding, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	byOrigin := map[string][]logicChainSession{}
	// 编排层已取得的会话也进入链式阶段。
	if opts.HighPrivCookie != "" || opts.HighPrivToken != "" {
		// 来源站点由端点归属决定，在下方端点循环补齐。
	}
	seenSession := map[string]bool{}
	for _, f := range initial {
		origin := probeOriginOf(f.URL)
		if origin == "" {
			continue
		}
		cookie, token := findingSession(f)
		sourceTitle := f.Title
		// 创建账号但没有直接签发会话时，先补一步测试账号登录。
		if cookie == "" && token == "" && f.TestUsername != "" && f.TestPassword != "" {
			if sess, loginFinding, ok := loginChainTestAccount(ctx, client, origin, f.TestUsername, f.TestPassword, endpoints, opts); ok {
				loginFinding.Chain = f.Title + " → 测试账号登录"
				loginFinding.Detail = "链式路径：" + loginFinding.Chain + "。" + loginFinding.Detail
				out = append(out, loginFinding)
				cookie, token = sess.cookie, sess.token
				sourceTitle = f.Title + " → 测试账号登录"
			}
		}
		if cookie == "" && token == "" {
			continue
		}
		low := f.Kind == LogicOpenRegister || f.Kind == LogicAccountCreate || f.Kind == LogicCredLogin
		key := origin + "|" + cookie + "|" + token
		if !seenSession[key] {
			seenSession[key] = true
			byOrigin[origin] = append(byOrigin[origin], logicChainSession{cookie: cookie, token: token, source: sourceTitle, low: low})
		}
	}
	if len(byOrigin) == 0 {
		return out
	}
	existing := map[string]bool{}
	for _, f := range initial {
		existing[f.Kind+"|"+f.URL] = true
	}
	for origin, sessions := range byOrigin {
		var eps []LogicEndpoint
		for _, ep := range endpoints {
			if probeOriginOf(ep.URL) == origin && !logicPathDangerous(ep.URL) {
				eps = append(eps, ep)
			}
		}
		// 会话链只取每站前 40 个端点，避免大型站点的链路验证无限膨胀。
		if len(eps) > 40 {
			eps = eps[:40]
		}
		for _, sess := range sessions {
			for _, ep := range eps {
				if ctx.Err() != nil {
					return out
				}
				chainEp := ep
				if chainEp.Cookie == "" {
					chainEp.Cookie = sess.cookie
				}
				if chainEp.AuthToken == "" {
					chainEp.AuthToken = sess.token
				}
				chainOpts := opts
				if sess.low {
					chainOpts.LowPrivCookie, chainOpts.LowPrivToken = sess.cookie, sess.token
				} else {
					chainOpts.HighPrivCookie, chainOpts.HighPrivToken = sess.cookie, sess.token
				}
				candidates := []LogicFinding{}
				if f, ok := probeIDOR(ctx, client, chainEp, http.MethodGet, DeepResponse{}, chainOpts); ok {
					candidates = append(candidates, f)
				}
				if sess.low {
					if f, ok := probeVertical(ctx, client, chainEp, http.MethodGet, chainOpts); ok {
						candidates = append(candidates, f)
					}
				}
				if f, ok := ProbeCORS(ctx, client, chainEp, chainOpts); ok {
					candidates = append(candidates, f)
				}
				for _, f := range candidates {
					key := f.Kind + "|" + f.URL
					if existing[key] {
						continue
					}
					existing[key] = true
					f.Chain = sess.source + " → 会话复用 → " + f.Title
					f.Detail = "链式路径：" + f.Chain + "。" + f.Detail
					out = append(out, f)
				}
			}
		}
	}
	return out
}
