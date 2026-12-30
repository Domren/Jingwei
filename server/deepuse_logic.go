package server

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/report"
	"github.com/Domren/jingwei/scanner"
)

// 逻辑漏洞专项探测任务执行器（确定性、全自动、只证明存在性）。
//
// 与 SQL/XSS 专项验证同构：从 params.points 收端点 → scanner.LogicProbe 逐点判定
// → 命中的写 finding + 原始报文 + 自动报告。安全闸在 scanner 层硬约束（只读方法、
// 跳过 delete/remove 等写端点、上传仅无害 .txt），这里只负责编排与落库。

func (r *deepRun) runLogicProbe(summary map[string]any) (string, string, string, map[string]any) {
	stage := "logic_probe"
	summary["kind"] = db.DeepTaskLogicProbe

	// 任务级墙钟：此前 wall_seconds 只写入参数未生效，慢站点会一直拖到全局 15 分钟。
	// 现在真正约束本轮逻辑探测；到点即停，已拿到的有效发现仍正常落库。
	probeCtx := r.ctx
	if wallSeconds := intParamDefault(r.task.Params, "wall_seconds", 600); wallSeconds > 0 {
		var cancel context.CancelFunc
		probeCtx, cancel = context.WithTimeout(r.ctx, time.Duration(wallSeconds)*time.Second)
		defer cancel()
	}

	endpoints := r.collectLogicEndpoints()
	// 直接创建的 logic_probe 任务（无 params.points）此前只收 target+17 个常见路径，
	// 永不读页面与 JS；这里把漏扫收尾基线同款的 JS 接口提取接到独立任务上。
	jsTimeout := time.Duration(intParamDefault(r.task.Params, "timeout_seconds", 12)) * time.Second
	jsClient := scanner.NewDeepClientWithProxy(jsTimeout, r.taskProxy())
	jsEntry := strings.TrimSpace(r.task.Target)
	if jsEntry == "" {
		if tgs := stringSliceParam(r.task.Params, "targets"); len(tgs) > 0 {
			jsEntry = strings.TrimSpace(tgs[0])
		}
	}
	jsEndpoints, jsAuthParams, jsHardcoded := extractJSLogicEndpoints(probeCtx, jsClient, jsEntry)
	if len(jsEndpoints) > 0 {
		endpoints = mergeLogicEndpoints(endpoints, jsEndpoints)
	}
	if len(jsEndpoints) > 0 || len(jsAuthParams) > 0 || len(jsHardcoded) > 0 {
		r.logf(stage, "JS 接口提取：入口 %s，新增接口 %d 个、鉴权参数 %d 个、硬编码值 %d 个（合并后端点 %d 个）",
			jsEntry, len(jsEndpoints), len(jsAuthParams), len(jsHardcoded), len(endpoints))
	}
	summary["js_endpoints"] = len(jsEndpoints)
	summary["endpoints"] = len(endpoints)
	if len(endpoints) == 0 {
		return "failed", stage, "没有可探测的逻辑漏洞端点", summary
	}

	opts := scanner.LogicOptions{
		Concurrency:    intParamDefault(r.task.Params, "concurrency", 6),
		Timeout:        time.Duration(intParamDefault(r.task.Params, "timeout_seconds", 12)) * time.Second,
		Proxy:          r.taskProxy(),
		MaxEndpoints:   intParamDefault(r.task.Params, "max_points", 200),
		LowPrivCookie:  stringFromMap(r.task.Params, "low_priv_cookie"),
		HighPrivCookie: stringFromMap(r.task.Params, "high_priv_cookie"),
		AllowUpload:    boolParamDefault(r.task.Params, "allow_upload", true),
		Logf:           func(format string, args ...any) { r.logf(stage, format, args...) },
	}
	// JS 提取的鉴权参数与硬编码值（传空/传硬编码认证绕过）
	if aps, ok := r.task.Params["js_auth_params"].([]any); ok {
		for _, p := range aps {
			if s, ok := p.(string); ok && s != "" {
				opts.AuthParams = append(opts.AuthParams, s)
			}
		}
	}
	if hc, ok := r.task.Params["js_hardcoded_auth"].(map[string]any); ok {
		opts.HardcodedAuth = map[string]string{}
		for k, v := range hc {
			if s, ok := v.(string); ok {
				opts.HardcodedAuth[k] = s
			}
		}
	}
	// JS 提取的鉴权参数/硬编码值（params 显式传入的优先）
	if len(jsAuthParams) > 0 {
		seenAuth := map[string]bool{}
		for _, p := range opts.AuthParams {
			seenAuth[strings.ToLower(p)] = true
		}
		for _, p := range jsAuthParams {
			if !seenAuth[strings.ToLower(p)] {
				seenAuth[strings.ToLower(p)] = true
				opts.AuthParams = append(opts.AuthParams, p)
			}
		}
	}
	if len(jsHardcoded) > 0 {
		if opts.HardcodedAuth == nil {
			opts.HardcodedAuth = map[string]string{}
		}
		for k, v := range jsHardcoded {
			if _, ok := opts.HardcodedAuth[k]; !ok {
				opts.HardcodedAuth[k] = v
			}
		}
	}
	// 直接逻辑任务也可显式开启自动会话：先登录取高/低权会话，再进入链式检测。
	// 这样批量复测不必先跑完整 POC 漏扫，仍能覆盖注册→登录→越权/CORS 等链。
	if boolParam(r.task.Params, "auto_session") && opts.HighPrivCookie == "" && opts.LowPrivCookie == "" {
		origin := probeOrigin(r.task.Target)
		if origin == "" && len(endpoints) > 0 {
			origin = probeOrigin(endpoints[0].URL)
		}
		if origin != "" {
			loginURLs := make([]string, 0, len(endpoints))
			for _, ep := range endpoints {
				loginURLs = append(loginURLs, ep.URL)
			}
			sessClient := scanner.NewDeepClientWithProxy(opts.Timeout, opts.Proxy)
			high, low := scanner.AcquireLogicSessions(probeCtx, sessClient, origin, loginURLs, opts)
			opts.HighPrivCookie, opts.LowPrivCookie = high, low
			r.logf(stage, "自动会话获取：高权=%v 低权=%v，供链式越权/CORS 检测", high != "", low != "")
			// 拿不到会话必须显式告警：链式越权、跨会话 CORS 对比、IDOR 换 id 取他人数据
			// 全部以「有高/低权会话」为前提。静默失败会让整批任务看起来「扫过了、没问题」，
			// 实际是这类最值钱的检测根本没执行——生产上 597/606 个任务都是这个状态。
			if high == "" && low == "" {
				r.logf(stage, "⚠ 自动会话获取失败：链式越权/跨会话 CORS/IDOR 换 id 检测本轮全部跳过，"+
					"仅执行无会话检测（未授权访问、敏感文件、配置类）。"+
					"若目标是登录后业务，请传 low_priv_cookie / high_priv_cookie，或先跑 POC 漏扫建立会话")
				summary["session_warning"] = "自动会话获取失败，链式越权/CORS/IDOR 检测已跳过"
			}
		} else {
			r.logf(stage, "⚠ 无法解析目标 origin，自动会话获取跳过：%q", r.task.Target)
			summary["session_warning"] = "目标 origin 解析失败，自动会话未获取"
		}
	}
	r.logf(stage, "开始逻辑漏洞探测：%d 个端点（未授权/越权/认证绕过/无害上传/JS传参绕过），JS鉴权参数 %d 个", len(endpoints), len(opts.AuthParams))

	findings := scanner.LogicProbe(probeCtx, endpoints, opts)
	summary["proved"] = len(findings)

	// 资产定位：一次批量查出所有命中端点对应的资产 id，避免逐条 finding 往返数据库。
	// 口径见 db.AssetIDsByProbeOrigins：service/http 的 url 全等优先，miss 再按 host
	// 精确落到域名 / IP 资产。**不能**按 host 去匹配 service 资产——同 IP 多端口下会把
	// 漏洞挂到错误端口；但域名 / IP 资产本身唯一，挂上去不会指错对象。
	origins := make([]string, 0, len(findings))
	for _, f := range findings {
		if o := probeOrigin(f.URL); o != "" {
			origins = append(origins, o)
		}
	}
	assetByOrigin := r.pg.AssetIDsByProbeOrigins(origins)

	written := 0
	logicWritten := 0
	byKind := map[string]int{}
	timedOut := probeCtx.Err() != nil
	// 超时不再丢弃已证明的漏洞：probeCtx 到点只应阻止「继续探测」，落库是纯写操作，
	// 没有理由因为墙钟到点就把已经拿到手的证据扔掉。此前 byKind 计数写在 break 之后，
	// 日志会出现「证明 2 条，落库 0 条（map[]）」——证明数与落库数的差额就是这么丢的。
	for _, f := range findings {
		byKind[f.Kind]++
		if r.ctx.Err() != nil {
			// 只有父级上下文（任务被取消 / 服务重启）才真正中止落库。
			break
		}
		if r.writeLogicFinding(f, assetByOrigin) {
			written++
			// 口径拆分：只有权限/认证/业务规则类才算逻辑漏洞，其余分流到
			// exposure- / misconfig- 等前缀下（见 logickind_fix26.go）。
			if logicKindIsLogic(f.Kind) {
				logicWritten++
			}
		}
	}
	if timedOut {
		r.logf(stage, "⚠ 探测墙钟已到（wall_seconds=%d）：本轮提前停止，已证明的 %d 条仍已落库",
			intParamDefault(r.task.Params, "wall_seconds", 600), written)
		summary["wall_timeout"] = true
	}
	summary["written"] = written
	summary["logic_written"] = logicWritten
	summary["non_logic_written"] = written - logicWritten
	summary["by_kind"] = byKind
	r.setProgress(stage, map[string]any{"endpoints": len(endpoints), "proved": len(findings), "written": written})
	r.logf(stage, "逻辑漏洞探测完成：证明 %d 条，落库 %d 条（其中逻辑漏洞口径 %d 条，非逻辑漏洞 %d 条）（%v）",
		len(findings), written, logicWritten, written-logicWritten, byKind)
	return "done", stage, "", summary
}

// collectLogicEndpoints 从 params.points、params.targets 或 task.Target 收端点。
// 支持直接创建逻辑漏洞检测任务：传 target（单个 URL）或 params.targets（URL 数组）即可，
// 无需先跑资产测绘。也可传 params.points（完整端点列表，含 method/params/cookie）。
func (r *deepRun) collectLogicEndpoints() []scanner.LogicEndpoint {
	out := []scanner.LogicEndpoint{}
	seen := map[string]bool{}
	add := func(rawURL string) {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return
		}
		method := "GET"
		key := method + " " + rawURL
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, scanner.LogicEndpoint{URL: rawURL, Method: method, Source: "logic"})
	}
	// 1) params.points（完整端点列表，与注入点同形状）
	for _, m := range mapSliceParam(r.task.Params, "points") {
		rawURL := stringFromMap(m, "url")
		if rawURL == "" {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(stringFromMap(m, "method")))
		if method == "" {
			method = "GET"
		}
		key := method + " " + rawURL
		if seen[key] {
			continue
		}
		seen[key] = true
		ep := scanner.LogicEndpoint{
			URL:    rawURL,
			Method: method,
			Cookie: usableSession(stringFromMap(m, "cookie")),
			Source: displayOr(stringFromMap(m, "source"), "logic"),
		}
		if ps, ok := m["params"].([]any); ok {
			for _, p := range ps {
				if s, ok := p.(string); ok && s != "" {
					ep.Params = append(ep.Params, s)
				}
			}
		}
		out = append(out, ep)
	}
	// 2) params.targets（URL 数组，直接创建任务时传入）
	for _, u := range stringSliceParam(r.task.Params, "targets") {
		add(u)
	}
	// 3) task.Target（单个 URL，自动创建时传入）
	if len(out) == 0 && r.task.Target != "" {
		add(r.task.Target)
		// 补充常见登录/管理端点，让 ProbeDefaultCred / probeBrokenAuth / probeAuthBypass 有目标可探
		origin := r.task.Target
		// 去掉末尾斜杠
		origin = strings.TrimRight(origin, "/")
		commonPaths := []string{
			"/login", "/admin/login", "/api/auth/login", "/api/login",
			"/user/login", "/signin", "/admin/", "/admin",
			"/api/user/info", "/api/admin/info", "/api/me",
			"/admin/index.php", "/manage/", "/dashboard",
			"/api/system", "/api/dashboard", "/system/",
		}
		for _, p := range commonPaths {
			add(origin + p)
		}
	}
	return out
}

// writeLogicFinding 把一条已证明的逻辑漏洞落库（finding + 资产关联 + 原始报文 + 自动报告 + 扫描结果关联）。
//
// assetByOrigin 是本轮批量查好的 origin -> assetID 映射。资产关联缺失是历史缺陷：
// 原实现直接 UpsertFinding(0, 0, ..., nil, key)，task_id / node_id / asset_ids 全空，
// 而 UpsertFinding 的 INSERT 语句里根本没有 asset_url 列，于是这些漏洞在库里成了孤儿——
// 按资产树、按任务、按 URL 检索都查不到，页面上显示 0（生产上 610 条全部如此）。
func (r *deepRun) writeLogicFinding(f scanner.LogicFinding, assetByOrigin map[string]int64) bool {
	templateID := logicTemplateID(f.Kind)
	name := f.Title
	severity := f.Severity
	if severity == "" {
		severity = "high"
	}
	target := f.URL
	// summary 里的类别标签跟随口径，避免非逻辑漏洞被描述成「逻辑漏洞探测」。
	summary := fmt.Sprintf("%s 在 %s 命中（%s探测 #%d）", name, target, logicKindLabel(f.Kind), r.task.ID)
	evidence := f.Detail + "\n\n" + f.Request + "\n" + f.Response
	key := findingDedupeKey(templateID, target)
	req := cleanHTTPText(f.Request, maxStoredHTTPRequest)
	resp := cleanHTTPText(f.Response, maxStoredHTTPResponse)

	// 资产定位：origin 命中资产就带上 id；命不中就只写 asset_url，绝不伪造资产 id。
	origin := probeOrigin(target)
	var assetIDs []int64
	if origin != "" {
		if aid, ok := assetByOrigin[origin]; ok && aid > 0 {
			assetIDs = []int64{aid}
		}
	}
	assetURL := db.NormalizeAssetURL(target)

	id, created, err := r.pg.UpsertFinding(0, 0, templateID, name, severity, summary, evidence,
		fmt.Sprintf("deep:%d", r.task.ID), assetIDs, key)
	if err != nil {
		r.logf("logic_probe", "写入逻辑漏洞发现失败 %s: %v", target, err)
		return false
	}
	if !created {
		r.logf("logic_probe", "逻辑漏洞已合并到既有发现 #%d（%s）", id, target)
	}
	// 补 asset_url 列与 finding_assets 关联表（UpsertFinding 不写这两处）。
	if err := r.pg.LinkFindingAsset(id, assetURL, assetIDs); err != nil {
		r.logf("logic_probe", "关联资产失败 #%d %s: %v", id, assetURL, err)
	} else if len(assetIDs) == 0 && assetURL != "" {
		r.logf("logic_probe", "⚠ 漏洞 #%d 未匹配到资产（%s）：已写 asset_url，但资产树仍归入「未关联资产」", id, assetURL)
	}
	if r.task.ScanTaskID != nil {
		if err := r.pg.LinkScanTaskResult(*r.task.ScanTaskID, id, db.ScanTaskResult{
			TemplateID: templateID,
			Name:       name,
			Severity:   strings.ToLower(severity),
			Host:       r.task.Target,
			MatchedAt:  target,
			Type:       logicKindName(f.Kind),
			Raw: map[string]any{
				"source":       "logic_probe",
				"deep_task_id": r.task.ID,
				"logic_kind":   f.Kind,
				"verdict":      "confirmed",
			},
		}); err != nil {
			r.logf("logic_probe", "关联扫描结果失败 %s: %v", target, err)
		}
	}
	autoReport := report.BuildFindingReport(report.FindingReportInput{
		FindingID:       id,
		Name:            name,
		VulnClass:       templateID,
		Severity:        severity,
		Status:          db.FindingPending,
		Summary:         summary,
		Evidence:        evidence,
		TaskDescription: fmt.Sprintf("#%d %s", r.task.ID, r.task.Name),
		Source:          fmt.Sprintf("%s探测任务 #%d（%s）", logicKindLabel(f.Kind), r.task.ID, f.Kind),
		TemplateID:      templateID,
		Host:            r.task.Target,
		MatchedAt:       target,
		Type:            "http",
		HTTPRequest:     req,
		HTTPResponse:    resp,
		POCDescription:  f.Detail,
		GeneratedAt:     time.Now(),
	})
	if err := r.pg.SetFindingHTTPArtifactsAndAutoReport(id, req, resp, autoReport); err != nil {
		r.logf("logic_probe", "保存逻辑漏洞报文/报告失败 %s: %v", target, err)
	}
	return true
}

func intParamDefault(params map[string]any, key string, def int) int {
	if params == nil {
		return def
	}
	switch v := params[key].(type) {
	case float64:
		if int(v) > 0 {
			return int(v)
		}
	case int:
		if v > 0 {
			return v
		}
	case string:
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &n); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func boolParamDefault(params map[string]any, key string, def bool) bool {
	if params == nil {
		return def
	}
	if v, ok := params[key].(bool); ok {
		return v
	}
	return def
}

const (
	logicJSMaxEndpoints = 120
	logicJSMaxScripts   = 12
)

// extractJSLogicEndpoints 抓取入口页面内联 JS 与同源 <script src> 文件，提取接口路径
// 与鉴权参数（拼接感知：baseURL + 相对路径、字符串拼接、模板字面量）。
// 供直接创建的 logic_probe 任务复用：这些任务没有 params.points，只有 target。
func extractJSLogicEndpoints(ctx context.Context, client *scanner.DeepClient, pageURL string) (
	[]scanner.LogicEndpoint, []string, map[string]string) {
	origin := probeOrigin(pageURL)
	if origin == "" || client == nil {
		return nil, nil, nil
	}
	if pageURL == origin {
		pageURL = origin + "/"
	}
	seen := map[string]bool{}
	eps := make([]scanner.LogicEndpoint, 0, 32)
	addURL := func(raw string) {
		if len(eps) >= logicJSMaxEndpoints {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || scanner.LogicPathDangerous(raw) {
			return
		}
		key := u.Path
		if seen[key] {
			return
		}
		seen[key] = true
		eps = append(eps, scanner.LogicEndpoint{URL: raw, Method: "GET", Source: "js"})
	}
	authSeen := map[string]bool{}
	var authParams []string
	hardcoded := map[string]string{}
	collectAuth := func(body string) {
		for _, p := range scanner.ExtractJSAuthParams(body) {
			lp := strings.ToLower(p)
			if !authSeen[lp] {
				authSeen[lp] = true
				authParams = append(authParams, lp)
			}
		}
		for k, v := range scanner.ExtractJSHardcodedAuth(body) {
			lk := strings.ToLower(k)
			if _, ok := hardcoded[lk]; !ok {
				hardcoded[lk] = v
			}
		}
	}
	resp := client.Do(ctx, scanner.DeepRequest{Method: "GET", URL: pageURL, Timeout: 10 * time.Second})
	if resp.Error != "" || resp.Body == "" {
		return nil, nil, nil
	}
	for _, ep := range scanner.ExtractJSEndpoints(resp.Body, origin) {
		addURL(ep)
	}
	collectAuth(resp.Body)

	scripts := logicScriptURLsFromBody(resp.Body, pageURL)
	if len(scripts) > logicJSMaxScripts {
		scripts = scripts[:logicJSMaxScripts]
	}
	for _, jsURL := range scripts {
		if ctx.Err() != nil {
			break
		}
		r := client.Do(ctx, scanner.DeepRequest{Method: "GET", URL: jsURL, Timeout: 10 * time.Second})
		if r.Error != "" || r.Body == "" {
			continue
		}
		for _, ep := range scanner.ExtractJSEndpoints(r.Body, origin) {
			addURL(ep)
		}
		collectAuth(r.Body)
	}
	return eps, authParams, hardcoded
}

// mergeLogicEndpoints 按 method+URL 去重合并端点，保留原有顺序。
func mergeLogicEndpoints(base, extra []scanner.LogicEndpoint) []scanner.LogicEndpoint {
	seen := map[string]bool{}
	out := make([]scanner.LogicEndpoint, 0, len(base)+len(extra))
	add := func(e scanner.LogicEndpoint) {
		if e.URL == "" {
			return
		}
		m := strings.ToUpper(strings.TrimSpace(e.Method))
		if m == "" {
			m = "GET"
		}
		key := m + " " + e.URL
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, e)
	}
	for _, e := range base {
		add(e)
	}
	for _, e := range extra {
		add(e)
	}
	return out
}
