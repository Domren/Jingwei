package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/scanner"
)

// prescanPortSpec keeps the prescan on the explicitly requested port when the
// goal names a non-standard one (e.g. a CTF sandbox at host:10800). Expanding
// to the whole web port set would reach unrelated services that share the same
// host/IP, which is out of scope for that goal.
func prescanPortSpec(port int) string {
	if port <= 0 || port == 80 || port == 443 {
		return "web"
	}
	return strconv.Itoa(port)
}

// prescanGroup 是一份端口规格下要摸的目标：指到奇数端口的目标只摸那个口，web 类目标共用
// "web"。混成一份清单会变成 N 只目标 × 全量 web 口的探测量。
type prescanGroup struct {
	portSpec string
	urls     []string
}

func groupTargetsByPortSpec(ts []seedTarget) []prescanGroup {
	idx := map[string]int{}
	out := []prescanGroup{}
	for _, t := range ts {
		spec := prescanPortSpec(t.port)
		if i, ok := idx[spec]; ok {
			out[i].urls = append(out[i].urls, t.rawURL)
			continue
		}
		idx[spec] = len(out)
		out = append(out, prescanGroup{portSpec: spec, urls: []string{t.rawURL}})
	}
	return out
}

func appendUniqueStr(dst []string, seen map[string]bool, add ...string) []string {
	for _, v := range add {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		dst = append(dst, v)
	}
	return dst
}

// mergeDiscoverResults 把分组探测并成一份再落库：同一只 IP 被两个端口组摸到时必须去重，
// 否则会重复登记资产、并把探测量算成虚高的覆盖。
func mergeDiscoverResults(dst, src *scanner.DiscoverResult) {
	if dst == nil || src == nil {
		return
	}
	if dst.Resolved == nil {
		dst.Resolved = &scanner.Resolved{}
	}
	if dst.Resolved.DomainsByIP == nil {
		dst.Resolved.DomainsByIP = map[string][]string{}
	}
	seenIP := map[string]bool{}
	for _, ip := range dst.Resolved.IPs {
		seenIP[ip] = true
	}
	dst.Resolved.IPs = appendUniqueStr(dst.Resolved.IPs, seenIP, src.Resolved.IPs...)
	seenDomain := map[string]bool{}
	for _, d := range dst.Resolved.Domains {
		seenDomain[d] = true
	}
	dst.Resolved.Domains = appendUniqueStr(dst.Resolved.Domains, seenDomain, src.Resolved.Domains...)
	seenURL := map[string]bool{}
	for _, u := range dst.Resolved.FixedURLs {
		seenURL[u] = true
	}
	dst.Resolved.FixedURLs = appendUniqueStr(dst.Resolved.FixedURLs, seenURL, src.Resolved.FixedURLs...)
	if dst.Resolved.Unresolved == nil {
		dst.Resolved.Unresolved = map[string]string{}
	}
	for host, why := range src.Resolved.Unresolved {
		dst.Resolved.Unresolved[host] = why
	}
	for ip, ds := range src.Resolved.DomainsByIP {
		// 去重按「同一 IP 下」的域名清单做：全局 Domains 集合不包含只挂在 DomainsByIP 上的
		// 域名，用它当闸会把同一条域名重复塞进同一 IP。
		perIP := map[string]bool{}
		for _, d := range dst.Resolved.DomainsByIP[ip] {
			perIP[d] = true
		}
		dst.Resolved.DomainsByIP[ip] = appendUniqueStr(dst.Resolved.DomainsByIP[ip], perIP, ds...)
	}
	seenPort := map[string]bool{}
	for _, pf := range dst.Ports {
		seenPort[pf.IP+":"+strconv.Itoa(pf.Port)] = true
	}
	for _, pf := range src.Ports {
		k := pf.IP + ":" + strconv.Itoa(pf.Port)
		if seenPort[k] {
			continue
		}
		seenPort[k] = true
		dst.Ports = append(dst.Ports, pf)
	}
	seenSvc := map[string]bool{}
	for _, sv := range dst.Services {
		seenSvc[sv.URL] = true
	}
	for _, sv := range src.Services {
		if seenSvc[sv.URL] {
			continue
		}
		seenSvc[sv.URL] = true
		dst.Services = append(dst.Services, sv)
	}
	seenP := map[string]bool{}
	for _, p := range dst.PortList {
		seenP[strconv.Itoa(p)] = true
	}
	for _, p := range src.PortList {
		if seenP[strconv.Itoa(p)] {
			continue
		}
		seenP[strconv.Itoa(p)] = true
		dst.PortList = append(dst.PortList, p)
	}
}

// prescanTask runs a bounded asset-discovery + POC pre-screen before the planner's
// first round, so an LLM task starts from structured reconnaissance instead of the
// goal text alone. This is the code-side enforcement of #96「先探测后渗透」: the
// discovery results are persisted as assets (and POC hits as findings), and a
// summary fact node is written so the planner's graph overview surfaces them.
// Best-effort: any failure is logged and the task proceeds without pre-scan data.
//
// 清单里解析到的每个目标都进预扫（过去只取第一条，12 条授权目标里 11 条开局既不在资产图上
// 也没被探测，覆盖只能等 planner 一轮轮补）。
func (s *Server) prescanTask(ctx context.Context, t *Task) {
	if t == nil {
		return
	}
	log.Printf("[prescan] task %s: 进入 prescanTask", t.ID)
	if s.m == nil {
		log.Printf("[prescan] task %s: manager 为空，跳过", t.ID)
		return
	}
	log.Printf("[prescan] task %s: Assets() 返回 ok=%v", t.ID, s.m.Assets() != nil)
	if s.m.Assets() == nil {
		return
	}
	cands := parseTargetList(t.Goal)
	log.Printf("[prescan] task %s: 目标解析 %d 个", t.ID, len(cands))
	if len(cands) == 0 {
		cands = parseTargetList(t.Description)
	}
	if len(cands) == 0 {
		// 资产测绘回退：目标写的是企业名称 → 工信部 ICP 备案查询 → 备案域名成为
		// 种子目标，走完整「资产发现 + POC 初筛」链路。查询失败（OCR 未配置等）
		// 只播报原因并返回，任务本身不失败。
		if fallback := s.icpSeedTargets(ctx, t, t.Goal+"\n"+t.Description); len(fallback) > 0 {
			cands = fallback
		}
	}
	if len(cands) == 0 {
		// 之前这里静默 return：用户看到的是「任务建了但没扫」，不知道是目标没识别出来。
		s.prescanLog(t, "prescan", "预扫跳过：未能从任务目标/描述中识别出可扫描目标（请把域名/IP 写进目标，或先在 ICP 查询里补企业域名）")
		log.Printf("[prescan] task %s: 未识别到扫描目标，跳过预扫", t.ID)
		return
	}
	gw := s.llmHost()
	s.prescanLog(t, "prescan", fmt.Sprintf("预扫开始：%d 个目标（端口探测 → HTTP 探测 → 应用层发现）", len(cands)))
	rules, ruleErr := s.m.PG().ListAssetInterceptRules()
	kept := make([]seedTarget, 0, len(cands))
	for _, c := range cands {
		if gw != "" && c.host == gw {
			log.Printf("[prescan] task %s: 目标 %s 是 LLM 网关，跳过预扫", t.ID, c.host)
			continue
		}
		if ruleErr == nil {
			if one, err := scanner.ParseTargets([]string{c.rawURL}); err == nil {
				if reason, blocked := scanTargetBlockReason(rules, one); blocked {
					// 逐条指名、只丢这一条：拦掉一只不该让其余授权目标一起失去预扫。
					log.Printf("[prescan] task %s: 目标命中拦截规则，跳过该目标: %s", t.ID, reason)
					continue
				}
			}
		}
		kept = append(kept, c)
	}
	if len(kept) == 0 {
		s.prescanLog(t, "prescan", "预扫跳过：全部目标都被拦截规则或 LLM 网关过滤")
		return
	}

	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round", Summary: "第 0 轮资产发现 + POC 初筛"})

	merged := &scanner.DiscoverResult{Resolved: &scanner.Resolved{DomainsByIP: map[string][]string{}}}
	apps := []scanner.AppSystem{}
	allTargets := []scanner.Target{}
	for _, g := range groupTargetsByPortSpec(kept) {
		targets, err := scanner.ParseTargets(g.urls)
		if err != nil {
			log.Printf("[prescan] task %s: %v", t.ID, err)
			continue
		}
		res, err := scanner.Discover(ctx, targets, scanner.DiscoverOptions{
			Ports: g.portSpec, Concurrency: 200, Timeout: 900 * time.Millisecond,
			PortTimeout: 1 * time.Second,
			MaxProbes: 0, MaxPortChecks: 0, // 2026-12-18：取消上限
			Logf: func(format string, args ...any) { log.Printf("[prescan "+t.ID+"] "+format, args...) },
		})
		if err != nil {
			log.Printf("[prescan] task %s: 资产发现失败（端口规格 %s）: %v", t.ID, g.portSpec, err)
			continue
		}
		// 应用层发现加整体超时：单服务候选多、探测慢时会把预扫拖到几十分钟
		// （实测任务 #2136 卡在这里 2 分钟无进展、无扫描记录）。预扫只做初筛，
		// 超时就带着已完成的部分往下走，POC 初筛不依赖它跑满。
		appCtx, appCancel := context.WithTimeout(ctx, 90*time.Second)
		gapps, _ := scanner.AppDiscover(appCtx, res.Services, scanner.AppDiscoverOptions{
			MaxCandidates: 240, Concurrency: 8, Timeout: 8 * time.Second,
			Logf: func(format string, args ...any) { log.Printf("[prescan "+t.ID+"] "+format, args...) },
		})
		if appCtx.Err() != nil {
			s.prescanLog(t, "prescan", "应用层发现超过 90 秒，已截断并按当前结果继续（不影响后续 POC 初筛）")
		}
		appCancel()
		mergeDiscoverResults(merged, res)
		apps = append(apps, gapps...)
		allTargets = append(allTargets, targets...)
	}

	// 解析失败的域名逐条播报：以前整批失败只打一条日志，用户看不出是哪个目标的问题。
	if merged.Resolved != nil && len(merged.Resolved.Unresolved) > 0 {
		names := make([]string, 0, len(merged.Resolved.Unresolved))
		for host := range merged.Resolved.Unresolved {
			names = append(names, host)
		}
		sort.Strings(names)
		s.prescanLog(t, "prescan", fmt.Sprintf("以下目标解析失败已跳过（不影响其余目标）：%s", strings.Join(names, ", ")))
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	as := s.m.Assets()
	summary := prescanPersist(t, as, taskID, kept, merged, apps)
	s.prescanLog(t, "prescan", fmt.Sprintf("预扫完成：%v 个 Web 服务、%v 个应用系统、%v 个开放端口",
		summary["services"], summary["app_systems"], summary["open_ports"]))
	summary["targets"] = len(kept)

	templates := prescanTemplates(s.m.PG(), merged.Services, apps)
	pocCandidates := 0
	if len(templates) > 0 {
		s.prescanLog(t, "prescan", fmt.Sprintf("POC 初筛开始：%d 个模板（指纹匹配 + dast 回退）", len(templates)))
		nrun := scanner.RunNuclei(ctx, templates, prescanNucleiTargets(merged, allTargets, apps), scanner.NucleiOptions{
			RateLimit: 100, Concurrency: 8, TimeoutSeconds: 120,
		})
		pocCandidates = prescanPersistCandidates(ctx, t, nrun.Results)
		// 同步落一条漏扫记录（done 态、不进队列）：漏扫页面由此能看到任务创建
		// 自动触发的 POC 初筛与命中明细，而不是只在任务探索图里留 fact。
		s.prescanScanRecord(t, kept, len(templates), nrun.Results)
	} else {
		// 指纹没匹配到任何模板：整段 POC 初筛跳过。但记录必须留——否则用户看到
		// 「任务建了、漏扫页什么都没有」，分不清是没跑还是跑了没命中。
		s.prescanLog(t, "prescan", "POC 初筛跳过：指纹未匹配到可用模板（0 个模板），已记录本次结果")
		s.prescanScanRecord(t, kept, 0, nil)
	}

	summary["poc_candidates"] = pocCandidates
	if origin, err := t.Store.OriginFactID(); err == nil && origin > 0 {
		_, _ = t.Store.AddNode(db.KindFact, map[string]any{
			"text": fmt.Sprintf("预扫完成：目标 %d 个、开放端口 %d、Web 服务 %d、应用系统 %d、POC 初筛候选 %d（未验证，需专项工具确认）",
				len(kept), summary["open_ports"], summary["services"], summary["app_systems"], pocCandidates),
			"prescan": summary,
		}, 5, "confirmed", "system", []int64{origin})
	}
	log.Printf("[prescan] task %s 完成: %v", t.ID, summary)
}

// prescanPersist writes discovery + app-layer results into the shared asset
// ledger (tagged with the task id and auto-scope) and returns a small digest.
func prescanPersist(t *Task, as *db.AssetStore, taskID int64, seeds []seedTarget, res *scanner.DiscoverResult, apps []scanner.AppSystem) map[string]any {
	summary := map[string]any{"resolved_ips": len(res.Resolved.IPs), "open_ports": len(res.Ports), "services": len(res.Services)}

	portsByIP := map[string][]db.PortService{}
	for _, pf := range res.Ports {
		label := pf.Service
		if label == "" {
			label = "tcp"
		}
		portsByIP[pf.IP] = append(portsByIP[pf.IP], db.PortService{Port: pf.Port, Service: label})
	}
	serviceIPs := map[string]bool{}
	for _, svc := range res.Services {
		if svc.IP != "" {
			serviceIPs[svc.IP] = true
		}
	}
	for _, ip := range res.Resolved.IPs {
		ports := portsByIP[ip]
		if len(ports) == 0 && !serviceIPs[ip] {
			continue
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
		id, err := as.UpsertIP(db.UpsertIPReq{IP: ip, OpenPorts: ports, TaskID: taskID})
		if err == nil && id > 0 {
			_ = as.SetTaskAssetSource(taskID, id, "task", "预扫端口探测", nil)
			// 预扫发现的 IP 自动纳入任务测试范围——不AddAutoScope 的话 Guard 会拦掉
			// 对这些 IP 的后续探测（"不在授权范围内"）。
			_ = as.AddAutoScope(taskID, "ip", "", "", ip)
			// ip_port 严格粒度：还要把 (host, port) 登记为 target 授权对，否则
			// checkIPPortGranularity 会按端口拦截。
			if t != nil && t.ScopeGranularity == db.ScopeGranularityIPPort {
				for _, pf := range ports {
					_ = as.AddTaskTargetScope(taskID, ip, pf.Port)
				}
			}
		}
	}
	for _, svc := range res.Services {
		status := svc.StatusCode
		length := svc.ContentLength
		id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: svc.URL, Technologies: svc.Technologies, StatusCode: &status,
			ContentLength: &length, PageTitle: svc.Title, IP: svc.IP, TaskID: taskID,
		})
		if err == nil && id > 0 {
			_ = as.SetTaskAssetSource(taskID, id, "task", "预扫 Web 服务", nil)
			_ = as.AddAutoScope(taskID, "service", "", svc.URL, svc.IP)
		}
	}
	for _, app := range apps {
		status := app.StatusCode
		length := app.ContentLength
		id, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: app.URL, Technologies: app.Technologies, StatusCode: &status,
			ContentLength: &length, PageTitle: app.Title, IP: app.IP, TaskID: taskID,
		})
		if err == nil && id > 0 {
			_ = as.SetTaskAssetSource(taskID, id, "task", "预扫应用层系统", nil)
			_ = as.AddAutoScope(taskID, "service", "", app.URL, app.IP)
		}
	}
	summary["app_systems"] = len(apps)

	// 每个授权目标都进自动范围：过去只有被 seed 的那一条进去，其余目标即使被摸到也算范围外。
	// IP 用带端口的原始 URL 落范围，不再压成 "http://ip"。
	for _, seed := range seeds {
		if net.ParseIP(seed.host) == nil {
			_ = as.AddAutoScope(taskID, "subdomain", seed.host, "", "")
			continue
		}
		_ = as.AddAutoScope(taskID, "service", "", seed.rawURL, seed.host)
	}
	return summary
}

// prescanLog 把预扫阶段写到任务活动流，让页面能看见进度（预扫可能跑十几分钟）。
func (s *Server) prescanLog(t *Task, worker, summary string) {
	if s == nil || s.engine == nil || t == nil || summary == "" {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: worker, Kind: "text", Summary: summary})
}

// prescanTemplates selects POC templates by fingerprint match (the same
// auto-mode logic as the LLM-free scanner), capped for a fast pre-screen.
func prescanTemplates(pg *db.DB, services []scanner.WebService, apps []scanner.AppSystem) []scanner.NucleiTemplate {
	techSet := map[string]bool{}
	all := append(append([]scanner.WebService{}, services...), appsToServices(apps)...)
	for _, svc := range all {
		for _, tech := range svc.Technologies {
			techSet[tech] = true
		}
	}
	techs := make([]string, 0, len(techSet))
	for tech := range techSet {
		techs = append(techs, tech)
	}
	sort.Strings(techs)
	// 无指纹不再直接放弃：MatchTemplates 自带 dast 回退（反射型 SSTI/XSS 等无需
	// 特定指纹的通用模板），与完整漏扫管线（scans.go selectTemplates）行为对齐。
	// 此前 len(techs)==0 直接 return nil，指纹识别失败=预扫一个 POC 都不发。
	metas, err := pg.ListEnabledPOCMetadata()
	if err != nil {
		return nil
	}
	smeta := make([]scanner.TemplateMeta, 0, len(metas))
	for _, p := range metas {
		if p.Protocol == "workflow" {
			continue
		}
		smeta = append(smeta, scanner.TemplateMeta{ID: p.ID, TemplateID: p.TemplateID, Name: p.Name, Tags: p.Tags, Fingerprint: p.Fingerprint})
	}
	ids := scanner.MatchTemplates(techs, smeta)
	if len(ids) == 0 {
		return nil
	}
	if len(ids) > maxAutoTemplates {
		ids = ids[:maxAutoTemplates]
	}
	pocs, err := pg.POCTemplatesByIDs(ids)
	if err != nil {
		return nil
	}
	out := make([]scanner.NucleiTemplate, 0, len(pocs))
	seen := map[string]bool{}
	for _, p := range pocs {
		if p.Protocol == "workflow" || strings.TrimSpace(p.Content) == "" || seen[p.TemplateID] {
			continue
		}
		seen[p.TemplateID] = true
		out = append(out, scanner.NucleiTemplate{ID: p.TemplateID, Content: p.Content})
	}
	return out
}

func appsToServices(apps []scanner.AppSystem) []scanner.WebService {
	out := make([]scanner.WebService, 0, len(apps))
	for _, app := range apps {
		out = append(out, scanner.WebService{
			URL: app.URL, Host: app.Host, IP: app.IP, Port: app.Port, Scheme: app.Scheme,
			StatusCode: app.StatusCode, Title: app.Title, Server: app.Server,
			Technologies: app.Technologies, ContentLength: app.ContentLength,
		})
	}
	return out
}

// prescanNucleiTargets builds a small, high-signal target list for the pre-screen:
// every discovered web service plus non-web open ports.
func prescanNucleiTargets(res *scanner.DiscoverResult, raw []scanner.Target, apps []scanner.AppSystem) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, svc := range res.Services {
		add(svc.URL)
	}
	for _, pf := range res.Ports {
		if scanner.IsWebPort(pf.Port) {
			continue
		}
		add(net.JoinHostPort(pf.IP, strconv.Itoa(pf.Port)))
	}
	if len(out) == 0 {
		for _, t := range raw {
			if t.Kind == scanner.KindURL {
				add(t.URL)
			} else if t.Kind != scanner.KindCIDR {
				add(t.Host)
			}
		}
	}
	return out
}

// prescanPersistCandidates records nuclei POC hits as exploration facts instead
// of findings. A template hit only says a response looked interesting —
// product-tagged POCs routinely match pages that merely load the product's
// front-end assets — and the prescan has no specialized verifier, so promoting
// a hit straight to a finding let a mismatched medium POC enter the confirmed
// list with nothing but a curl command as evidence. A candidate keeps the raw
// request/response (bounded) so the lead can be replayed; the planner upgrades
// a lead through report_finding only after verification.
func prescanPersistCandidates(ctx context.Context, t *Task, results []scanner.NucleiResult) int {
	if t == nil || t.Store == nil {
		return 0
	}
	count := 0
	for _, r := range results {
		req, resp := strings.TrimSpace(r.Request), strings.TrimSpace(r.Response)
		if req == "" || resp == "" {
			log.Printf("[prescan] task %s: POC %s 命中缺少原始请求/响应，按不可复现跳过", t.ID, r.TemplateID)
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(r.Severity))
		if sev == "" {
			sev = "info"
		}
		name := firstNonEmpty(r.Name, r.TemplateID)
		target := firstNonEmpty(r.MatchedAt, r.Host)
		detail := fmt.Sprintf("模板：%s\n危险等级：%s\n命中：%s\n结论：POC 初筛命中，未经专项工具或人工验证；组件指纹命中不代表目标存在该漏洞。\n",
			r.TemplateID, sev, target)
		if len(r.Extracted) > 0 {
			detail += "提取：\n- " + strings.Join(r.Extracted, "\n- ") + "\n"
		}
		detail += "\n原始请求：\n" + prescanClipPacket(req) + "\n\n原始响应：\n" + prescanClipPacket(resp)
		if _, err := t.Store.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("POC 初筛候选（未验证）：%s 于 %s", name, target),
			"detail":     detail,
			"evidence":   fmt.Sprintf("nuclei 模板 %s 命中 %s（%s）", r.TemplateID, target, sev),
			"confidence": "inferred",
			"template":   r.TemplateID,
			"severity":   sev,
			"matched_at": target,
		}, 5, "confirmed", "prescan", nil); err != nil {
			log.Printf("[prescan] task %s: 写入 POC 候选失败 %s: %v", t.ID, r.TemplateID, err)
			continue
		}
		count++
	}
	return count
}

// prescanScanRecord writes the pre-scan POC pass into scan_tasks/scan_task_results
// as one finished record, so the 漏扫 page shows every task-creation-triggered POC
// run with its hit details. Best-effort: a bookkeeping failure only logs — the
// prescan already served the planner, and a record-write error must not fail the task.
func (s *Server) prescanScanRecord(t *Task, kept []seedTarget, templateCount int, results []scanner.NucleiResult) {
	if s == nil || s.m == nil || s.m.PG() == nil || t == nil || len(kept) == 0 {
		return
	}
	targets := make([]string, 0, len(kept))
	for _, k := range kept {
		targets = append(targets, k.rawURL)
	}
	summary := map[string]any{
		"prescan":        true,
		"task_id":        t.ID,
		"templates":      templateCount,
		"poc_candidates": len(results),
		"note":           "任务创建自动预扫：命中为未验证候选，planner 验证后升级为发现",
	}
	rec, err := s.m.PG().InsertPrescanScanRecord(
		fmt.Sprintf("任务 #%s 预扫 POC 初筛", t.ID), targets, summary)
	if err != nil {
		log.Printf("[prescan] task %s: 写入漏扫记录失败: %v", t.ID, err)
		return
	}
	stored := 0
	for _, res := range results {
		sev := strings.ToLower(strings.TrimSpace(res.Severity))
		if sev == "" {
			sev = "info"
		}
		if _, err := s.m.PG().AddScanTaskResult(rec.ID, 0, db.ScanTaskResult{
			TemplateID: res.TemplateID,
			Name:       res.Name,
			Severity:   sev,
			Host:       res.Host,
			MatchedAt:  res.MatchedAt,
			Type:       res.Type,
			Curl:       res.Curl,
			Extracted:  res.Extracted,
			Raw:        sanitizeNucleiRaw(res.Raw),
		}); err != nil {
			log.Printf("[prescan] task %s: 保存漏扫命中 %s 失败: %v", t.ID, res.TemplateID, err)
			continue
		}
		stored++
	}
	s.prescanLog(t, "prescan", fmt.Sprintf("漏扫记录 #%d 已生成：模板 %d 个、命中 %d 条（未验证候选）", rec.ID, templateCount, stored))
}

// prescanClipPacket bounds one raw packet carried inside a candidate fact; the
// full exchange can always be replayed from the target, and a fact is a lead,
// not the evidence of record.
func prescanClipPacket(s string) string {
	const maxPrescanPacket = 16 << 10
	if len(s) <= maxPrescanPacket {
		return s
	}
	cut := maxPrescanPacket
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n…（已截断，可对目标复放）"
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
