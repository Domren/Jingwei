package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// API 文档链式探测：发现契约 → 解析接口 → 只拦删除/篡改 → 自动尝试 GET/HEAD/POST → 实证数据。
//
// 安全约束（硬编码，不依赖提示词）：
//   - 只禁止「删除」和「篡改」两类破坏性操作；写/上传/支付/认证/密钥/配置/文件/日志/
//     命令等路径与参数均不禁止，POST 方法同样允许自动尝试；
//   - 删除/篡改动作命中路径或参数名即整条跳过，一个包都不发；
//   - 尝试请求均为无害载荷：GET/HEAD 无 body，POST 仅发送空 JSON 对象 {}（GraphQL 仅只读 query）；
//   - 路径占位符只用默认值/example/枚举值或无害的 1 / test 替换；
//   - 每站点最多尝试 60 个接口、并发 4，避免打挂目标。

const (
	LogicAPIUnauthCall = "api_unauthorized_call" // API 契约接口未授权调用（实证返回业务数据）
	maxSafeAPICalls    = 60
	apiChainWorkers    = 4
)

// 只拦「删除」和「篡改」：命中路径或参数名即整条跳过，一个包都不发。
// 与 logicDangerousPath 保持同一口径（删除/破坏性动作），并补充「篡改现有数据」的动作词。
// 写方法、上传、支付、认证、密钥、配置、文件、日志、命令等词不再作为拦截理由。
var apiHighRiskOp = regexp.MustCompile(`(?i)(delete|remove|drop|destroy|clear|wipe|flush|purge|truncate|erase|del\b|rm\b|unlink|update|edit|modify|save|set\b|patch|overwrite|replace|alter|assign|bind|unbind|enable|disable|approve|reject|publish|grant|revoke|reset|shutdown|reboot|exec|install|uninstall|format|kill|terminate|删除|清空|销毁|重置|篡改|修改|更新|覆盖|停用|启用)`)
var apiHighRiskParam = regexp.MustCompile(`(?i)(delete|remove|drop|destroy|truncate|erase|update|edit|modify|save|set\b|patch|overwrite|replace|alter|exec|eval|删除|清空|销毁|篡改|修改|更新)`)

// APISafeCall 是从 API 契约中解析出的一个可安全尝试的只读接口。
type APISafeCall struct {
	Method  string
	URL     string
	Path    string
	DocURL  string
	Blocked string // 被高危规则拦截的原因（仅统计，不发包）
	GraphQL string // GraphQL 只读 query（非空时走 POST）
}

// APIVerifiedCall 是已实证「未授权调用返回真实业务数据」的接口。
type APIVerifiedCall struct {
	Call     APISafeCall
	Snippet  string
	Request  string
	Response string
}

func apiStr(v any) string {
	s, _ := v.(string)
	return s
}

func apiMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// parseAPISpec 解析 Swagger 2 / OpenAPI 3 / GraphQL introspection 响应。
// 返回可尝试接口列表、契约内接口总数、被删除/篡改规则跳过的数量、契约类型。
func parseAPISpec(body, origin, docURL string) ([]APISafeCall, int, int, string) {
	body = strings.TrimSpace(body)
	if len(body) < 30 || (body[0] != '{' && body[0] != '[') {
		return nil, 0, 0, ""
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return nil, 0, 0, ""
	}

	// ---- GraphQL introspection ----
	if schema := apiMap(apiMap(doc["data"])["__schema"]); schema != nil {
		return parseGraphQLSchema(schema, docURL)
	}
	if _, hasSchema := doc["__schema"]; hasSchema {
		return parseGraphQLSchema(apiMap(doc["__schema"]), docURL)
	}

	// ---- Swagger 2 / OpenAPI 3 ----
	paths := apiMap(doc["paths"])
	if len(paths) == 0 {
		return nil, 0, 0, ""
	}
	base := ""
	if bp := apiStr(doc["basePath"]); bp != "" {
		base = bp
	} else if servers, ok := doc["servers"].([]any); ok && len(servers) > 0 {
		if srv := apiMap(servers[0]); srv != nil {
			if u := apiStr(srv["url"]); u != "" {
				if pu, err := url.Parse(u); err == nil {
					base = pu.Path
					// 绝对 URL 指向其它主机时以该主机为准，但不得跨出原站。
					if pu.Scheme != "" && pu.Host != "" {
						if ou, err := url.Parse(origin); err == nil && pu.Host != ou.Host {
							origin = pu.Scheme + "://" + pu.Host
						}
					}
				}
			}
		}
	}
	base = strings.TrimRight(base, "/")
	if base != "" && !strings.HasPrefix(base, "/") {
		base = "/" + base
	}

	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	calls := []APISafeCall{}
	total, blocked := 0, 0
	for _, p := range keys {
		if !strings.HasPrefix(p, "/") || len(p) > 300 {
			continue
		}
		total++
		ops := apiMap(paths[p])
		for _, method := range []string{"get", "head", "post"} {
			op := apiMap(ops[method])
			if op == nil {
				continue
			}
			fullPath := base + p
			if reason := apiPathUnsafe(fullPath, op); reason != "" {
				blocked++
				continue
			}
			if u := buildSafeAPIURL(origin, docURL, fullPath, op); u != "" {
				calls = append(calls, APISafeCall{
					Method: strings.ToUpper(method), URL: u, Path: fullPath, DocURL: docURL,
				})
				if len(calls) >= maxSafeAPICalls {
					return calls, total, blocked, "openapi"
				}
			} else {
				blocked++
			}
		}
	}
	return calls, total, blocked, "openapi"
}

func apiPathUnsafe(fullPath string, op map[string]any) string {
	if apiHighRiskOp.MatchString(fullPath) {
		return "高危路径"
	}
	// 整条路径含占位符时必须逐段校验参数名
	if strings.Contains(fullPath, "{") {
		for _, m := range regexp.MustCompile(`\{([^}]+)\}`).FindAllStringSubmatch(fullPath, -1) {
			if apiHighRiskParam.MatchString(m[1]) {
				return "高危路径参数 " + m[1]
			}
		}
	}
	if op == nil {
		return ""
	}
	for _, p := range []any{op["parameters"]} {
		arr, ok := p.([]any)
		if !ok {
			continue
		}
		for _, item := range arr {
			param := apiMap(item)
			if param == nil {
				continue
			}
			name := apiStr(param["name"])
			if apiHighRiskParam.MatchString(name) {
				return "高危参数 " + name
			}
		}
	}
	return ""
}

func benignParamValue(name string, schema map[string]any) string {
	if schema == nil {
		if regexp.MustCompile(`(?i)(id|no|num|page|size|limit|offset|count)`).MatchString(name) {
			return "1"
		}
		return "test"
	}
	if d := schema["default"]; d != nil {
		if s := fmt.Sprint(d); s != "" && len(s) <= 32 {
			return s
		}
	}
	if e := schema["example"]; e != nil {
		if s := fmt.Sprint(e); s != "" && len(s) <= 32 {
			return s
		}
	}
	if arr, ok := schema["enum"].([]any); ok && len(arr) > 0 {
		if s := fmt.Sprint(arr[0]); s != "" && len(s) <= 32 {
			return s
		}
	}
	if regexp.MustCompile(`(?i)(integer|number|int|long|float|double)`).MatchString(apiStr(schema["type"])) {
		return "1"
	}
	return "test"
}

func buildSafeAPIURL(origin, docURL, fullPath string, op map[string]any) string {
	// 路径占位符替换
	pathParams := map[string]string{}
	for _, item := range []any{op["parameters"]} {
		arr, ok := item.([]any)
		if !ok {
			continue
		}
		for _, x := range arr {
			p := apiMap(x)
			if p == nil {
				continue
			}
			if strings.EqualFold(apiStr(p["in"]), "path") {
				name := apiStr(p["name"])
				pathParams[name] = benignParamValue(name, apiMap(p["schema"]))
			}
		}
	}
	resolved := regexp.MustCompile(`\{([^}]+)\}`).ReplaceAllStringFunc(fullPath, func(m string) string {
		k := strings.Trim(m, "{}")
		if v, ok := pathParams[k]; ok {
			return url.PathEscape(v)
		}
		return "1"
	})
	u := origin + resolved
	// 只补必填 query 参数，值均为无害默认值/example/枚举值
	q := url.Values{}
	for _, item := range []any{op["parameters"]} {
		arr, ok := item.([]any)
		if !ok {
			continue
		}
		for _, x := range arr {
			p := apiMap(x)
			if p == nil || !strings.EqualFold(apiStr(p["in"]), "query") {
				continue
			}
			req, _ := p["required"].(bool)
			if !req {
				continue
			}
			name := apiStr(p["name"])
			if name == "" || apiHighRiskParam.MatchString(name) {
				return ""
			}
			val := benignParamValue(name, apiMap(p["schema"]))
			if apiHighRiskOp.MatchString(val) {
				return ""
			}
			q.Set(name, val)
		}
	}
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

// parseGraphQLSchema 从 introspection 结果中提取无参标量 query 字段，构造只读查询。
func parseGraphQLSchema(schema map[string]any, docURL string) ([]APISafeCall, int, int, string) {
	queryType := apiStr(apiMap(schema["queryType"])["name"])
	if queryType == "" {
		return nil, 0, 0, ""
	}
	types, _ := schema["types"].([]any)
	scalarTypes := map[string]bool{}
	for _, t := range types {
		m := apiMap(t)
		if m != nil && apiStr(m["kind"]) == "SCALAR" {
			scalarTypes[apiStr(m["name"])] = true
		}
	}
	fields := []string{}
	total, blocked := 0, 0
	for _, t := range types {
		m := apiMap(t)
		if m == nil || apiStr(m["name"]) != queryType {
			continue
		}
		fl, _ := m["fields"].([]any)
		for _, f := range fl {
			fm := apiMap(f)
			if fm == nil {
				continue
			}
			total++
			name := apiStr(fm["name"])
			if strings.HasPrefix(name, "__") || apiHighRiskOp.MatchString(name) || apiHighRiskParam.MatchString(name) {
				blocked++
				continue
			}
			if args, _ := fm["args"].([]any); len(args) > 0 {
				blocked++
				continue
			}
			tk := apiMap(fm["type"])
			if tk == nil {
				blocked++
				continue
			}
			// 只接受标量或非空标量列表
			typeName := apiStr(tk["name"])
			if typeName == "" {
				of := apiMap(tk["ofType"])
				if of != nil {
					typeName = apiStr(of["name"])
				}
			}
			if !scalarTypes[typeName] {
				blocked++
				continue
			}
			fields = append(fields, name)
			if len(fields) >= 8 {
				break
			}
		}
	}
	if len(fields) == 0 {
		return nil, total, blocked, "graphql"
	}
	return []APISafeCall{{
		Method:  "POST",
		Path:    "/graphql",
		DocURL:  docURL,
		GraphQL: "{ " + strings.Join(fields, " ") + " }",
	}}, total, blocked, "graphql"
}

// apiCallsToEndpoints 把契约中可尝试的接口（含 POST）转换为 LogicProbe 端点，
// 供后续认证绕过 / 身份伪造 / 未授权访问等探测器继续串联。
func apiCallsToEndpoints(calls []APISafeCall) []LogicEndpoint {
	out := make([]LogicEndpoint, 0, len(calls))
	seen := map[string]bool{}
	for _, c := range calls {
		if c.URL == "" {
			continue
		}
		key := c.Method + " " + c.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, LogicEndpoint{URL: c.URL, Method: c.Method, Source: "api-docs"})
	}
	return out
}

// looksLikeAPIData 判定只读 API 返回了真实业务数据。
// 比 looksLikeProtectedData 更贴合 REST 响应：结构化 data/list/rows/records 数组对象
// 即使字段名不含 phone/idcard 等显式敏感词，只要值非空且非错误信封，也算实证。
func looksLikeAPIData(resp DeepResponse) bool {
	if resp.StatusCode != 200 || resp.Error != "" || isStaticResponse(resp) || isFrontendHTML(resp) {
		return false
	}
	body := decodeUnicode(resp.Body)
	if reAuthFailure.MatchString(body) || reServerFailure.MatchString(body) || isAnonymousGuestPayload(body) {
		return false
	}
	if !logicHasDataField(body) {
		return false
	}
	return reSensitiveData.MatchString(body) ||
		regexp.MustCompile(`(?i)"(data|list|rows|records|items|result|results)"\s*:\s*\[\s*\{`).MatchString(body)
}

// attemptSafeAPICalls 自动尝试契约中非删除/篡改接口（含 POST），返回实证拿到业务数据的调用。
func attemptSafeAPICalls(ctx context.Context, client *DeepClient, calls []APISafeCall, opts LogicOptions) ([]APIVerifiedCall, int, int) {
	if len(calls) == 0 {
		return nil, 0, 0
	}
	sem := make(chan struct{}, apiChainWorkers)
	var mu sync.Mutex
	verified := []APIVerifiedCall{}
	attempted, protected := 0, 0
	var wg sync.WaitGroup
	for _, c := range calls {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(call APISafeCall) {
			defer wg.Done()
			defer func() { <-sem }()
			req := DeepRequest{Method: call.Method, URL: call.URL, Timeout: opts.Timeout}
			if call.GraphQL != "" {
				body := fmt.Sprintf(`{"query":%q}`, call.GraphQL)
				req.Body, req.BodyType = body, "json"
			} else if strings.EqualFold(call.Method, "POST") {
				// 只发空 JSON 对象，绝不携带任何可篡改的字段。
				req.Body, req.BodyType = "{}", "json"
			}
			resp := client.Do(ctx, req)
			mu.Lock()
			attempted++
			isDenied := resp.StatusCode == 401 || resp.StatusCode == 403 || baselineExplicitlyDenies(resp)
			if isDenied {
				protected++
			}
			ok := !isDenied && resp.StatusCode == 200 && resp.Error == "" &&
				!isStaticResponse(resp) && !isFrontendHTML(resp) && looksLikeAPIData(resp)
			var snippet string
			if ok {
				body := decodeUnicode(resp.Body)
				if reAuthFailure.MatchString(body) || reServerFailure.MatchString(body) ||
					bodyEchoesRequestURL(resp.Body, call.URL) || isAnonymousGuestPayload(body) {
					ok = false
				} else {
					snippet = body
					if len(snippet) > 160 {
						snippet = snippet[:160]
					}
				}
			}
			if ok && len(verified) < 5 {
				verified = append(verified, APIVerifiedCall{
					Call: call, Snippet: snippet,
					Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
				})
			}
			mu.Unlock()
		}(c)
	}
	wg.Wait()
	sort.Slice(verified, func(i, j int) bool { return verified[i].Call.URL < verified[j].Call.URL })
	return verified, attempted, protected
}

// ProbeAPIDocsWithChain 是 API 文档链式探测入口：
// 返回文档发现、接口实证调用，以及可供后续逻辑探测串联的接口端点（含 POST）。
func ProbeAPIDocsWithChain(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) ([]LogicFinding, []LogicEndpoint) {
	findings := []LogicFinding{}
	derived := []LogicEndpoint{}
	seenDoc := map[string]bool{}
	process := func(body, docURL string, rawResp DeepResponse) {
		if seenDoc[docURL] {
			return
		}
		seenDoc[docURL] = true
		body = stripEchoedRequest(body, docURL, "")
		if !regexp.MustCompile(`(?i)(swagger|openapi|"paths"\s*:|"swagger"\s*:|api-docs|knife4j|graphql|redoc|"operations"\s*:|interfaceList)`).MatchString(body) {
			return
		}
		calls, total, blocked, specType := parseAPISpec(body, origin, docURL)
		if specType == "" || total == 0 {
			return
		}
		verified, attempted, protected := attemptSafeAPICalls(ctx, client, calls, opts)
		detail := fmt.Sprintf("%s 接口文档未授权暴露，解析出 %d 个接口；删除/篡改类已跳过 %d 个，自动尝试 %d 个接口（GET/HEAD/POST，%d 个返回鉴权拒绝），其中 %d 个未授权返回真实业务数据。",
			strings.ToUpper(specType), total, blocked, attempted, protected, len(verified))
		pathMatches := regexp.MustCompile(`(?i)"(/api/[^"]+|/v\d+/[^"]+|/swagger[^"]*)"`).FindAllStringSubmatch(body, -1)
		var paths []string
		seenPath := map[string]bool{}
		for _, m := range pathMatches {
			if !seenPath[m[1]] {
				seenPath[m[1]] = true
				paths = append(paths, m[1])
			}
		}
		if len(paths) > 0 {
			detail += fmt.Sprintf(" 暴露接口（前10）：%s。", strings.Join(paths[:min(len(paths), 10)], ", "))
		}
		names := []string{}
		for _, v := range verified {
			names = append(names, v.Call.Path)
		}
		if len(names) > 0 {
			detail += " 实证接口：" + strings.Join(names, ", ") + "。"
		}
		findings = append(findings, LogicFinding{
			Kind: LogicAPIDocs, URL: docURL, Method: "GET",
			Title: "API 文档未授权访问", Detail: detail,
			Severity: "medium", StatusCode: rawResp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: docURL}), Response: formatLogicResponse(rawResp),
		})
		for _, v := range verified {
			findings = append(findings, LogicFinding{
				Kind: LogicAPIUnauthCall, URL: callDisplayURL(v.Call), Method: v.Call.Method,
				Title: "API 接口未授权调用（可读取业务数据）",
				Detail: fmt.Sprintf("由未授权 %s 契约发现并自动尝试 %s %s，无凭据返回真实业务数据：%s",
					strings.ToUpper(specType), v.Call.Method, callDisplayURL(v.Call), v.Snippet),
				Severity: "high", StatusCode: 200,
				Request: v.Request, Response: v.Response,
			})
		}
		derived = append(derived, apiCallsToEndpoints(calls)...)
	}

	for _, p := range logicAPIDocsPaths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode != 200 || resp.Error != "" || len(resp.Body) < 30 {
			continue
		}
		if isFrontendHTML(resp) && !strings.Contains(strings.ToLower(resp.Body), "swagger") {
			continue
		}
		if looksLikeLoginOrDeny(resp) || bodyEchoesRequestURL(resp.Body, u) {
			continue
		}
		body := resp.Body
		process(body, u, resp)
		// /swagger-resources 常返回 [{"url":"/v1/swagger.json",...}]，
		// 需二级拉取其指向的真实契约（元筑 /v1/swagger.json 即属此类）。
		if strings.HasPrefix(p, "/swagger-resources") {
			var refs []struct {
				URL string `json:"url"`
			}
			if json.Unmarshal([]byte(body), &refs) == nil {
				for _, ref := range refs {
					if ctx.Err() != nil || ref.URL == "" {
						continue
					}
					specURL := ref.URL
					if strings.HasPrefix(specURL, "/") {
						specURL = origin + specURL
					} else if !strings.HasPrefix(specURL, "http://") && !strings.HasPrefix(specURL, "https://") {
						specURL = origin + "/" + specURL
					}
					if ou, err := url.Parse(specURL); err != nil || ou.Host != mustHost(origin) {
						continue
					}
					specResp := client.Do(ctx, DeepRequest{Method: "GET", URL: specURL, Timeout: opts.Timeout})
					if specResp.StatusCode == 200 && specResp.Error == "" {
						process(specResp.Body, specURL, specResp)
					}
				}
			}
		}
	}
	return findings, derived
}

func mustHost(origin string) string {
	if u, err := url.Parse(origin); err == nil {
		return u.Host
	}
	return ""
}

func callDisplayURL(c APISafeCall) string {
	if c.GraphQL != "" {
		return c.DocURL + " [GraphQL: " + c.GraphQL + "]"
	}
	return c.URL
}

// ProbeAPIDocs 保留原有签名，供单元测试与外部调用。
func ProbeAPIDocs(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	fs, _ := ProbeAPIDocsWithChain(ctx, client, origin, opts)
	return fs
}
