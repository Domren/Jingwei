package server

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/scanner"
)

// 逻辑漏洞检测固定基线：默认内置在自动化漏扫的收尾阶段（postProcess），与 SQL/XSS
// 注入基线并列。资产测绘完成后，自动读取 JS 文件、拼接 Web 接口，按站点分组排队
// logic_probe 专项任务，做未授权访问/水平越权/垂直越权/认证绕过/未授权上传的全自动判定。
//
// 安全闸在 scanner.LogicProbe 层硬约束：只读方法、跳过 delete/remove 等写端点、
// 上传仅无害 .txt 标记。这里只负责端点收集、分组与排队。

const (
	maxLogicProbeHosts   = 6   // 最多探测的站点数
	maxLogicPointsPerHost = 120 // 每站点端点上限
	logicJSExtractHosts  = 4   // 做 JS 深入提取的站点数
	logicBudgetSec       = 600 // 每个 logic_probe 任务的墙钟预算
)

// runLogicVulnBaseline 收集 Web 接口（含 JS 提取）并排队逻辑漏洞专项任务，返回任务数。
//
// 与资产指纹/POC 匹配完全无关：输入 services/apps 来自资产测绘阶段（Discover+AppDiscover），
// 只要是探测到的 Web 系统就纳入，不依赖任何指纹命中或 POC 模板匹配。逻辑漏洞（未授权/越权/
// 凭据泄露/信息泄露等）是业务层缺陷，指纹库认不认出这个 CMS 都不影响检测。
func (r *scanRun) runLogicVulnBaseline(services []scanner.WebService, apps []scanner.AppSystem, summary map[string]any) int {
	if r.s.deepMgr == nil {
		r.logf("logic", "深度任务执行器不可用，跳过逻辑漏洞基线")
		return 0
	}
	// 1) 资产测绘已发现的系统/服务作为种子端点。
	endpoints := logicSeedEndpoints(services, apps)

	// 2) 自动读取 JS 文件、拼接 Web 接口（对前几个 Web 服务做深入提取）。
	client := scanner.NewDeepClientWithProxy(10*time.Second, r.task.Proxy)
	// 累积 JS 提取的鉴权参数名与硬编码值（按 origin），供「传空/传硬编码」认证绕过。
	jsAuthParams := map[string]map[string]bool{}
	jsHardcoded := map[string]map[string]string{}
	collectJSAuth := func(origin, jsBody string) {
		if origin == "" {
			return
		}
		if jsAuthParams[origin] == nil {
			jsAuthParams[origin] = map[string]bool{}
		}
		for _, p := range scanner.ExtractJSAuthParams(jsBody) {
			jsAuthParams[origin][p] = true
		}
		if jsHardcoded[origin] == nil {
			jsHardcoded[origin] = map[string]string{}
		}
		for k, v := range scanner.ExtractJSHardcodedAuth(jsBody) {
			if _, ok := jsHardcoded[origin][k]; !ok {
				jsHardcoded[origin][k] = v
			}
		}
	}
	fetch := func(ctx context.Context, rawURL string) (int, []byte, error) {
		resp := client.Do(ctx, scanner.DeepRequest{Method: "GET", URL: rawURL, Timeout: 10 * time.Second})
		if resp.Error != "" {
			return resp.StatusCode, nil, fmt.Errorf("%s", resp.Error)
		}
		// 爬虫抓到的 JS/HTML 也提取鉴权参数（覆盖 FindURLs 深入抓取的资源）
		if strings.Contains(strings.ToLower(rawURL), ".js") || strings.Contains(resp.Headers.Get("Content-Type"), "javascript") || strings.Contains(resp.Headers.Get("Content-Type"), "html") {
			collectJSAuth(probeOrigin(rawURL), resp.Body)
		}
		return resp.StatusCode, []byte(resp.Body), nil
	}
	jsHosts := 0
	for _, svc := range services {
		if jsHosts >= logicJSExtractHosts || r.ctx.Err() != nil {
			break
		}
		if svc.URL == "" {
			continue
		}
		jsHosts++
		extracted := scanner.FindURLs(r.ctx, svc.URL, scanner.URLFinderOptions{
			Deep: true, MaxDepth: 2, MaxPages: 20, MaxJSFiles: 25, MaxResults: 300,
			SameHost: true, Fetch: fetch,
			Logf: func(format string, args ...any) { r.logf("logic", format, args...) },
		})
		for _, u := range extracted {
			if u.Kind == "api" || u.Kind == "page" {
				endpoints = append(endpoints, scanner.LogicEndpoint{URL: u.URL, Method: "GET", Source: u.Source})
			}
		}
		// 拼接感知：抓页面 HTML（含内联 JS）与外部 JS 文件，还原 baseURL + 相对路径 / 字符串拼接的接口。
		origin := probeOrigin(svc.URL)
		pageResp := client.Do(r.ctx, scanner.DeepRequest{Method: "GET", URL: svc.URL, Timeout: 10 * time.Second})
		if pageResp.Error == "" && pageResp.Body != "" {
			// 内联 JS：直接对页面 HTML 跑拼接提取
			for _, ep := range scanner.ExtractJSEndpoints(pageResp.Body, origin) {
				endpoints = append(endpoints, scanner.LogicEndpoint{URL: ep, Method: "GET", Source: "js"})
			}
			collectJSAuth(origin, pageResp.Body)
			// 外部 JS：从页面提取 <script src> 再逐个抓取
			for _, jsURL := range logicScriptURLsFromBody(pageResp.Body, svc.URL) {
				resp := client.Do(r.ctx, scanner.DeepRequest{Method: "GET", URL: jsURL, Timeout: 10 * time.Second})
				if resp.Error != "" || resp.Body == "" {
					continue
				}
				for _, ep := range scanner.ExtractJSEndpoints(resp.Body, origin) {
					endpoints = append(endpoints, scanner.LogicEndpoint{URL: ep, Method: "GET", Source: "js"})
				}
				collectJSAuth(origin, resp.Body)
				// JS 文件本身也作为端点，供硬编码密钥检测
				endpoints = append(endpoints, scanner.LogicEndpoint{URL: jsURL, Method: "GET", Source: "js"})
			}
		}
	}

	// 3) 按 origin 分组、去重、安全过滤、截断。
	byOrigin := map[string][]scanner.LogicEndpoint{}
	seen := map[string]bool{}
	for _, e := range endpoints {
		e.URL = strings.TrimSpace(e.URL)
		origin := probeOrigin(e.URL)
		if origin == "" {
			continue
		}
		u, err := url.Parse(e.URL)
		if err != nil {
			continue
		}
		// 跳过写端点（与 scanner 层一致，提前在排队前过滤）
		if scanner.LogicPathDangerous(e.URL) {
			continue
		}
		// 去重保留查询参数：?id=2 这类参数化端点是 IDOR/签名绕过的判定依据，
		// 只按 path 去重会把它们剥成无参端点，导致越权/验签探针拿不到参数。
		key := strings.ToUpper(e.Method) + " " + u.Path
		if u.RawQuery != "" {
			key += "?" + u.RawQuery
		}
		if seen[origin+"|"+key] {
			continue
		}
		seen[origin+"|"+key] = true
		if e.Method == "" {
			e.Method = "GET"
		}
		byOrigin[origin] = append(byOrigin[origin], e)
	}
	if len(byOrigin) == 0 {
		summary["logic_endpoints"] = 0
		return 0
	}

	// 3b) 为每个 origin 补充常见登录/管理端点（测绘不一定抓到这些路径，
	// 但 ProbeDefaultCred / probeBrokenAuth / probeAuthBypass 需要它们才能触发）。
	// 只在 origin 已有端点时补充，避免对纯静态站点浪费请求。
	commonLoginPaths := []string{
		"/login", "/admin/login", "/api/auth/login", "/api/login",
		"/user/login", "/signin", "/admin/Login", "/admin/index.php",
		"/admin/", "/admin", "/manager/login", "/system/login",
		"/api/user/info", "/api/admin/info", "/api/me",
		"/admin/api/login", "/auth/login", "/sso/login",
	}
	commonAdminPaths := []string{
		"/admin/", "/admin", "/manage/", "/manager/",
		"/dashboard", "/console", "/system/", "/api/admin",
		"/api/system", "/api/dashboard", "/admin/index",
	}
	for origin := range byOrigin {
		// 补充登录端点
		hasLogin := false
		for _, e := range byOrigin[origin] {
			if strings.Contains(strings.ToLower(e.URL), "/login") || strings.Contains(strings.ToLower(e.URL), "/signin") || strings.Contains(strings.ToLower(e.URL), "/auth") {
				hasLogin = true
				break
			}
		}
		if !hasLogin {
			for _, p := range commonLoginPaths {
				ep := scanner.LogicEndpoint{URL: origin + p, Method: "GET", Source: "synthetic_login"}
				u, err := url.Parse(ep.URL)
				if err != nil || scanner.LogicPathDangerous(ep.URL) {
					continue
				}
				key := "GET " + u.Path
				if !seen[origin+"|"+key] {
					seen[origin+"|"+key] = true
					byOrigin[origin] = append(byOrigin[origin], ep)
				}
			}
		}
		// 补充管理端点（供 probeVertical / probeAuthBypass）
		for _, p := range commonAdminPaths {
			ep := scanner.LogicEndpoint{URL: origin + p, Method: "GET", Source: "synthetic_admin"}
			u, err := url.Parse(ep.URL)
			if err != nil || scanner.LogicPathDangerous(ep.URL) {
				continue
			}
			key := "GET " + u.Path
			if !seen[origin+"|"+key] {
				seen[origin+"|"+key] = true
				byOrigin[origin] = append(byOrigin[origin], ep)
			}
		}
	}

	// 4) 按端点数排序，保留前 N 个站点。
	type og struct {
		origin string
		pts    []scanner.LogicEndpoint
	}
	ranked := make([]og, 0, len(byOrigin))
	for o, pts := range byOrigin {
		if len(pts) > maxLogicPointsPerHost {
			pts = pts[:maxLogicPointsPerHost]
		}
		ranked = append(ranked, og{origin: o, pts: pts})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if len(ranked[i].pts) != len(ranked[j].pts) {
			return len(ranked[i].pts) > len(ranked[j].pts)
		}
		return ranked[i].origin < ranked[j].origin
	})
	if len(ranked) > maxLogicProbeHosts {
		ranked = ranked[:maxLogicProbeHosts]
	}

	// 5) 每站点排一个 logic_probe 任务。
	scanID := r.task.ID
	tasks, totalPts := 0, 0
	for _, g := range ranked {
		if r.ctx.Err() != nil {
			break
		}
		// 会话接线：登录取高权/低权会话，高权附到端点测水平越权 IDOR，低权测垂直越权。
		var loginURLs []string
		for _, p := range g.pts {
			loginURLs = append(loginURLs, p.URL)
		}
		sessClient := scanner.NewDeepClientWithProxy(10*time.Second, r.task.Proxy)
		highSess, lowSess := scanner.AcquireLogicSessions(r.ctx, sessClient, g.origin, loginURLs, scanner.LogicOptions{Timeout: 10 * time.Second})
		if highSess != "" || lowSess != "" {
			r.logf("logic", "逻辑漏洞基线：%s 取得会话（高权=%v 低权=%v），接线 IDOR/垂直越权", g.origin, highSess != "", lowSess != "")
		}
		points := make([]map[string]any, 0, len(g.pts))
		for _, p := range g.pts {
			points = append(points, map[string]any{
				"url": p.URL, "method": p.Method, "params": p.Params,
				"cookie": p.Cookie, "source": p.Source,
			})
		}
		params := map[string]any{
			"points":       points,
			"max_points":   len(points),
			"wall_seconds": logicBudgetSec,
			"concurrency":  6,
			"allow_upload": true,
			"source":       "baseline",
			"proxy":        r.task.Proxy,
			"write_finding": r.task.CreateFindings,
		}
		// 会话不附到端点（避免把公开数据端点误判为"本就公开"而漏掉未授权访问），
		// 而是作为高/低权会话选项，由 IDOR/垂直越权探针单独取会话基线判定。
		if highSess != "" {
			params["high_priv_cookie"] = highSess
		}
		if lowSess != "" {
			params["low_priv_cookie"] = lowSess
		}
		// JS 提取的鉴权参数与硬编码值（传空/传硬编码认证绕过用）
		if ap := jsAuthParams[g.origin]; len(ap) > 0 {
			list := make([]string, 0, len(ap))
			for p := range ap {
				list = append(list, p)
			}
			params["js_auth_params"] = list
		}
		if hc := jsHardcoded[g.origin]; len(hc) > 0 {
			params["js_hardcoded_auth"] = hc
		}
		task, err := r.pg.CreateDeepTask(db.DeepTaskInput{
			Name:       "逻辑漏洞专项探测 · " + g.origin,
			Kind:       db.DeepTaskLogicProbe,
			Target:     g.origin,
			Params:     params,
			ScanTaskID: &scanID,
			AutoRun:    true,
		})
		if err != nil {
			r.logf("logic", "创建逻辑漏洞任务失败 %s: %v", g.origin, err)
			continue
		}
		tasks++
		totalPts += len(points)
		r.logf("logic", "逻辑漏洞基线：%s 排队 %d 个端点（任务 #%d）", g.origin, len(points), task.ID)
	}
	summary["logic_endpoints"] = totalPts
	summary["logic_tasks"] = tasks
	if tasks > 0 {
		r.s.deepMgr.wakeup()
	}
	r.logf("logic", "逻辑漏洞基线排队完成：%d 个站点、%d 个端点、%d 个专项任务", len(ranked), totalPts, tasks)
	return tasks
}

// logicSeedEndpoints 把资产测绘发现的服务与系统转成逻辑探测端点。
func logicSeedEndpoints(services []scanner.WebService, apps []scanner.AppSystem) []scanner.LogicEndpoint {
	out := []scanner.LogicEndpoint{}
	for _, svc := range services {
		if svc.URL != "" {
			out = append(out, scanner.LogicEndpoint{URL: svc.URL, Method: "GET", Source: "service"})
		}
	}
	for _, app := range apps {
		if app.URL != "" {
			out = append(out, scanner.LogicEndpoint{URL: app.URL, Method: "GET", Source: app.Source})
		}
	}
	return out
}

var logicScriptSrc = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)

// logicScriptURLsFromBody 从页面 HTML 提取同源 <script src> 的 JS 文件 URL（最多 25 个）。
func logicScriptURLsFromBody(body, pageURL string) []string {
	origin := probeOrigin(pageURL)
	pu, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, m := range logicScriptSrc.FindAllStringSubmatch(body, -1) {
		src := strings.TrimSpace(m[1])
		if src == "" || strings.HasPrefix(src, "data:") {
			continue
		}
		var abs string
		if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
			abs = src
		} else if strings.HasPrefix(src, "//") {
			abs = pu.Scheme + ":" + src
		} else if strings.HasPrefix(src, "/") {
			abs = origin + src
		} else {
			abs = origin + "/" + src
		}
		au, err := url.Parse(abs)
		if err != nil || au.Host != pu.Host {
			continue // 只抓同源 JS，不引第三方 CDN
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		out = append(out, abs)
		if len(out) >= 25 {
			break
		}
	}
	return out
}
