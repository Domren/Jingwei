package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Domren/jingwei/clock"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/evidence"
	"github.com/Domren/jingwei/honeydetect"
	"github.com/Domren/jingwei/report"
	"github.com/Domren/jingwei/scanner"
)

const (
	// maxParallelScans 是扫描任务的并行上限：批量漏扫（上百个批次）靠它把总时长
	// 从串行的几十小时压到几小时。每批内部仍有自己的探测/nuclei 并发，这里控制的是批次级。
	maxParallelScans     = 8
	maxScanPOCs          = 2000
	maxAutoTemplates     = 1000
	maxFullTemplates     = 10000
	maxScanNucleiTargets = 3000
	maxScanPortChecks    = 200000
	maxAppServices       = 50
	maxAppNucleiTargets  = 15

	// 原始报文可能非常大；保留足够复现的头部与正文，避免单条命中撑爆 findings。
	maxStoredHTTPRequest  = 64 << 10
	maxStoredHTTPResponse = 128 << 10
)

// appSourceRank orders app-layer discovery sources by signal strength: admin
// dictionaries first, then target-declared entries, then JS route extraction.
func appSourceRank(source string) int {
	switch source {
	case "dictionary":
		return 0
	case "robots", "sitemap":
		return 1
	case "js":
		return 2
	default:
		return 3
	}
}

// scanManager serializes LLM-free scan tasks inside the server process. Tasks
// are persisted in PostgreSQL, so queued work survives a restart and a single
// executor keeps network load predictable.
type scanManager struct {
	// parallelSem 限制同时执行的扫描任务数（直连任务唯一的并发闸）。
	parallelSem chan struct{}

	s    *Server
	wake chan struct{}

	mu     sync.Mutex
	cancel map[int64]context.CancelFunc
	// active 按队列分类计数：自动化漏扫/测绘/指纹（scan）与纯 POC 漏扫（poc_run）
	// 各用各的名额，前者默认 8、后者默认 4，互不挤占。
	active map[string]int
}

func newScanManager(s *Server) *scanManager {
	return &scanManager{
		parallelSem: make(chan struct{}, 32), s: s, wake: make(chan struct{}, 1),
		cancel: map[int64]context.CancelFunc{}, active: map[string]int{}}
}

const (
	settingScanConcurrency   = "scan_concurrency_limit"
	settingPocRunConcurrency = "poc_run_concurrency"
	// defaultPocRunConcurrency 是纯 POC 漏扫队列的默认并发：一个任务里目标不设上限，
	// 由队列按 4 个名额慢慢排队，一个跑完再放下一个。
	defaultPocRunConcurrency = 4
)

// scanQueueClasses 是调度器轮询的队列分类，顺序即优先级（同轮内先放自动化漏扫）。
var scanQueueClasses = []string{"scan", db.ScanQueueClassPocRun}

// scanConcurrencyLimit 返回扫描专用并发上限（与 task_concurrency_limit 完全独立）。
func (m *scanManager) scanConcurrencyLimit() int {
	return m.concurrencyLimit(settingScanConcurrency, maxParallelScans)
}

// pocRunConcurrencyLimit 返回纯 POC 漏扫队列的并发上限（默认 4，可在设置里调）。
func (m *scanManager) pocRunConcurrencyLimit() int {
	return m.concurrencyLimit(settingPocRunConcurrency, defaultPocRunConcurrency)
}

func (m *scanManager) concurrencyLimit(setting string, fallback int) int {
	limit := fallback
	if m == nil || m.s == nil || m.s.m == nil || m.s.m.pg == nil {
		return limit
	}
	if v, ok, _ := m.s.m.pg.GetSetting(setting); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 && n <= 32 {
			limit = n
		}
	}
	return limit
}

// classLimit 给出某一类队列此刻允许的在跑任务数。
func (m *scanManager) classLimit(class string) int {
	if class == db.ScanQueueClassPocRun {
		return m.pocRunConcurrencyLimit()
	}
	return m.scanConcurrencyLimit()
}

func (m *scanManager) acquireSlot(class string, limit int) bool {
	if class == "" {
		class = "scan"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active[class] >= limit {
		return false
	}
	m.active[class]++
	return true
}

func (m *scanManager) releaseSlot(class string) {
	if class == "" {
		class = "scan"
	}
	m.mu.Lock()
	if m.active[class] > 0 {
		m.active[class]--
	}
	m.mu.Unlock()
}

func (m *scanManager) start(ctx context.Context) {
	if m == nil || m.s.m.pg == nil {
		return
	}
	if n, err := m.s.m.pg.RecoverInterruptedScanTasks(); err != nil {
		log.Printf("[scan] recover interrupted tasks: %v", err)
	} else if n > 0 {
		log.Printf("[scan] 启动时将 %d 个中断的扫描任务标记为失败", n)
	}
	go m.loop(ctx)
}

func (m *scanManager) wakeup() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *scanManager) loop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		// 批量漏扫一次会建上百个扫描任务，串行跑不完（126 批 × 每批十几分钟）。
		// 改为并行：把队列里现在能认领的任务全部发出，同时最多 maxParallelScans
		// 个在跑，其余等名额。直连任务不走隧道名额，这里就是唯一的并发闸。
		// 2026-12-18：按队列分类各自限流——自动化漏扫与纯 POC 漏扫互不挤占。
		for {
			claimed := 0
			for _, class := range scanQueueClasses {
				limit := m.classLimit(class)
				for {
					// S4：扫描用自己独立的名额计数，不再经历 LLM 任务槽；
					// 上限可通过设置调整（scan_concurrency_limit / poc_run_concurrency，1..32）。
					if !m.acquireSlot(class, limit) {
						break
					}
					task, budget, err := m.claimNext(class)
					if err != nil {
						m.releaseSlot(class)
						log.Printf("[scan] claim queued task: %v", err)
						break
					}
					if task == nil {
						m.releaseSlot(class)
						break
					}
					claimed++
					m.parallelSem <- struct{}{}
					go func(t *db.ScanTask, b proxyBudget, cls string) {
						defer func() { <-m.parallelSem }()
						defer m.releaseSlot(cls)
						m.run(ctx, t, b)
					}(task, budget, class)
				}
			}
			if claimed == 0 {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-ticker.C:
		}
	}
}

// claimNext 按 FIFO 取下一个「现在能跑」的扫描。走隧道/代理的还要看那条通道有没有
// 剩余名额：满了就把它留在队列里并写明原因，而不是失败的、也不是把整条队列堵住
// ——后面排着的直连任务照样开工。class 为空表示不限分类（测试与兜底用）。
func (m *scanManager) claimNext(class string) (*db.ScanTask, proxyBudget, error) {
	var (
		queued []db.QueuedProxyTask
		err    error
	)
	if strings.TrimSpace(class) == "" {
		queued, err = m.s.m.pg.QueuedScanProxies(0)
	} else {
		queued, err = m.s.m.pg.QueuedScanProxiesByClass(class, 0)
	}
	if err != nil {
		return nil, proxyBudget{}, err
	}
	for _, q := range queued {
		budget := m.s.budget(q.Proxy)
		if !m.s.tunnels.acquire(budget) {
			note := queueNote(budget, m.s.tunnels.occupancy(budget.endpoint))
			if err := m.s.m.pg.SetScanTaskQueueNote(q.ID, note); err != nil {
				log.Printf("[scan] 记录排队原因失败 %d: %v", q.ID, err)
			}
			continue
		}
		claimed, err := m.s.m.pg.ClaimScanTask(q.ID)
		if err != nil {
			m.s.tunnels.release(budget)
			return nil, proxyBudget{}, err
		}
		if !claimed {
			// 别的执行者已经抢走这一格（或任务刚被取消），名额还回去看下一个候选。
			m.s.tunnels.release(budget)
			continue
		}
		task, err := m.s.m.pg.GetScanTask(q.ID)
		if err != nil {
			m.s.tunnels.release(budget)
			log.Printf("[scan] 认领后读取任务失败 %d: %v", q.ID, err)
			return nil, proxyBudget{}, err
		}
		return task, budget, nil
	}
	return nil, proxyBudget{}, nil
}

func (m *scanManager) run(parent context.Context, task *db.ScanTask, budget proxyBudget) {
	// 名额在整个任务期间占着：隧道被塞爆不是某一瞬间的事，从探测到 POC 到深挖
	// 全程都算这一条通道上的负载。
	defer m.s.tunnels.release(budget)
	timeout := time.Duration(task.TimeoutSeconds) * time.Second
	var ctx context.Context
	var cancel context.CancelFunc
	if timeout <= 0 {
		// 0 = 不限时，用户只要单次请求 5s 超时，不设任务级墙钟
		ctx, cancel = context.WithCancel(parent)
	} else {
		ctx, cancel = context.WithTimeout(parent, timeout)
	}
	defer cancel()

	m.mu.Lock()
	m.cancel[task.ID] = cancel
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.cancel, task.ID)
		m.mu.Unlock()
	}()

	run := &scanRun{s: m.s, pg: m.s.m.pg, task: task, ctx: ctx, progress: map[string]any{}, budget: budget}
	status, stage, errMsg, summary := run.execute()
	if summary == nil {
		summary = map[string]any{}
	}
	if err := m.s.m.pg.FinishScanTask(task.ID, status, stage, errMsg, summary); err != nil {
		log.Printf("[scan %d] finish: %v", task.ID, err)
	}
	// 两阶段流水线：指纹任务成功后激活它派生出的 POC 任务（blocked → queued）。
	if task.Phase == "discover" && status == "done" {
		if n, err := m.s.m.pg.ActivatePocTasks(task.ID); err != nil {
			log.Printf("[scan %d] 激活 POC 任务失败: %v", task.ID, err)
		} else if n > 0 {
			log.Printf("[scan %d] 指纹完成，激活 %d 个 POC 任务入队", task.ID, n)
			m.wakeup()
		}
	}
	// Automatic deep tasks are queued by execute(); record how many exist right
	// away so the scan list shows deep-dive progress without opening details.
	syncScanAutoSummary(m.s.m.pg, task.ID)
	log.Printf("[scan %d] %s (%s)", task.ID, status, stage)
}

func (m *scanManager) cancelTask(id int64) {
	m.mu.Lock()
	cancel := m.cancel[id]
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type scanRun struct {
	s    *Server
	pg   *db.DB
	task *db.ScanTask
	ctx  context.Context

	// budget 是这一轮在隧道/代理上的并发口径（F6）。零值表示不受约束。
	budget proxyBudget

	mu       sync.Mutex
	progress map[string]any

	// shellHosts records origins that already have a queued webshell upload, so
	// the weak-pass chain and the POC chain cannot upload twice to one host;
	// access is confined to the single scan goroutine.
	shellHosts map[string]bool
}

func (r *scanRun) logf(stage, format string, args ...any) {
	// 落库行带统一时间前缀（clock 包，全进程同一时间源）；容器标准输出仍用
	// 标准 logger 自带的时间戳，两者同源同秒，方便对照。
	line := clock.StampLine(fmt.Sprintf("[%s] %s", stage, fmt.Sprintf(format, args...)))
	log.Printf("[scan %d] %s", r.task.ID, line)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.pg.UpdateScanProgress(r.task.ID, stage, r.progress, line); err != nil {
		log.Printf("[scan %d] update progress: %v", r.task.ID, err)
	}
}

func (r *scanRun) setProgress(stage string, values map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, v := range values {
		r.progress[k] = v
	}
	if err := r.pg.UpdateScanProgress(r.task.ID, stage, r.progress, ""); err != nil {
		log.Printf("[scan %d] update progress: %v", r.task.ID, err)
	}
}

func (r *scanRun) execute() (status, stage, errMsg string, summary map[string]any) {
	summary = map[string]any{"mode": r.task.Mode}
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[scan %d] panic: %v\n%s", r.task.ID, rec, debug.Stack())
			status, stage, errMsg = "failed", "failed", fmt.Sprintf("扫描内部错误: %v", rec)
			summary = map[string]any{"mode": r.task.Mode}
		}
	}()

	targets, err := scanner.ParseTargets(r.task.Targets)
	if err != nil {
		return "failed", "failed", err.Error(), summary
	}
	// 2026-12-18：已标记蜜罐的目标直接跳过（不发起任何探测）。
	if hp, err := r.pg.Assets().HoneypotTargets(); err == nil && len(hp) > 0 {
		kept := make([]scanner.Target, 0, len(targets))
		skipped := 0
		for _, t := range targets {
			if hp[t.Host] {
				skipped++
				r.logf("guard", "目标 %s 已标记蜜罐，跳过", t.Host)
				continue
			}
			kept = append(kept, t)
		}
		if skipped > 0 {
			summary["honeypot_skipped"] = skipped
		}
		targets = kept
		if len(targets) == 0 {
			return "done", "done", "全部目标均已标记蜜罐，已跳过", summary
		}
	}
	rules, err := r.pg.ListAssetInterceptRules()
	if err != nil {
		return "failed", "failed", "加载资产拦截规则失败: " + err.Error(), summary
	}
	if reason, blocked := scanTargetBlockReason(rules, targets); blocked {
		return "failed", "failed", "目标命中资产拦截规则，已拒绝扫描：" + reason, summary
	}
	// 授权口径：漏扫任务即授权，目标清单就是本次范围（与创建侧 guardScanTargets 一致），
	// 客户授权清单不再作为执行前置；资产禁令（block 规则）仍生效。
	if deny, warn := r.s.guardScanTargets(targets); deny != "" {
		r.logf("guard", "目标被平台拒绝，未发起扫描：%s", deny)
		return "failed", "failed", "目标被平台拒绝，未发起扫描：" + deny, summary
	} else if warn != "" {
		r.logf("guard", "%s", warn)
	}
	if proxy := strings.TrimSpace(r.task.Proxy); proxy != "" {
		normalized, err := scanner.NormalizeProxyURL(proxy)
		if err != nil {
			return "failed", "failed", "代理地址无效: " + err.Error(), summary
		}
		r.task.Proxy = normalized
		r.logf("discover", "出站代理：%s（资产发现/弱口令/深度利用子任务均经此代理）", redactProxyURL(normalized))
	} else {
		r.task.Proxy = ""
	}

	// 纯 POC 模式（direct）：目标已是精确 URL，没有前置指纹计划。
	// 做一次轻量 HTTP 探测拿技术栈，选模板后直接跑 nuclei（不扫端口、不建资产图）。
	if r.task.Phase == "poc" && strings.TrimSpace(r.task.Plan) == "" {
		return r.executeDirectPOC(targets, summary)
	}
	if r.task.ResumeRequested {
		return r.executeResume(summary)
	}

	if line := r.budget.logLine(); line != "" {
		r.logf("budget", "%s", line)
	}
	// P2 2026-12-17：资产测绘旁路含子域名测绘——先把发现的子域名并入目标，
	// 后续端口/服务/HTTP(S)/应用发现与资产登记关联会统一覆盖到它们。
	// 安全修复 2026-12-17：子域名是「发现」出来的、不是用户显式指定的目标，
	// merge 前必须再过一次资产拦截规则（block）——命中禁令的子域名只跳过它自己、
	// 不拖垮整个测绘任务（区别于开头对用户显式目标的「整单拒绝」）。
	if r.task.Mode == "recon" {
		if extra := r.reconSubdomains(targets, summary, func(format string, args ...any) { r.logf("subdomain", format, args...) }); len(extra) > 0 {
			kept, blocked := filterBlockedTargets(rules, extra)
			if len(blocked) > 0 {
				summary["subdomains_blocked"] = len(blocked)
				r.logf("guard", "子域名测绘发现 %d 个目标命中资产拦截规则，已跳过：%s", len(blocked), strings.Join(blocked, "; "))
			}
			targets = append(targets, kept...)
		}
	}
	probeConcurrency := r.budget.clampProbes(100)
	r.logf("discover", "开始资产发现：%d 个目标，端口策略 %s（探测并发 %d）", len(targets), r.task.Ports, probeConcurrency)
	res, err := scanner.Discover(r.ctx, targets, scanner.DiscoverOptions{
		Ports:       r.task.Ports,
		Concurrency: probeConcurrency,
		Timeout:     5 * time.Second, // HTTP 探测 5s
		PortTimeout: 1 * time.Second, // 端口探测 1s（大部分关闭端口 200ms 拒绝）
		// 2026-12-18：按需取消上限（0 = 不限）：探测候选数、端口探测预算、IP 展开数都不再封顶，
		// 避免大目标直接失败或被静默截断；全端口策略不变。
		MaxProbes:             0,
		MaxPortChecks:         0,
		MaxHosts:              0,
		HoneypotPortThreshold: r.honeypotThreshold(),
		Proxy:                 r.task.Proxy,
		Logf:                  func(format string, args ...any) { r.logf("discover", format, args...) },
	})
	if err != nil {
		return r.aborted("资产发现失败: "+err.Error(), summary)
	}
	if r.ctx.Err() != nil {
		return r.aborted("扫描已中断", summary)
	}
	summary["resolved_ips"] = len(res.Resolved.IPs)
	summary["open_ports"] = len(res.Ports)
	summary["services"] = len(res.Services)
	r.setProgress("discover", map[string]any{
		"resolved_ips": len(res.Resolved.IPs),
		"open_ports":   len(res.Ports),
		"services":     len(res.Services),
	})

	assets, assetCount, exposureFindings := r.persistDiscovery(res)
	summary["assets"] = assetCount
	summary["exposure_findings"] = exposureFindings

	// 资产测绘只登记 http(s)://IP:端口 根 Web 资产：不再做应用层子路径/目录探测。
	var appSystems []scanner.AppSystem
	appLinked := 0
	if r.task.Mode != "recon" {
		appSystems, appLinked = r.runAppDiscovery(res, assets)
	}
	summary["app_systems"] = len(appSystems)
	if len(appSystems) > 0 {
		summary["app_systems_linked"] = appLinked
	}
	// P2 2026-12-17：资产/端口独立测绘模式（旁路）。recon 模式只做端口扫描、
	// 服务指纹、HTTP(S) 探测、根 Web 资产入库/关联，不跑应用层路径发现（目录探测）、
	// 目录枚举、弱口令、POC 漏扫与深度利用。
	// 资产已由 persistDiscovery + runAppDiscovery 全部登记并关联到本任务。
	if r.task.Mode == "recon" {
		r.logf("discover", "资产测绘模式完成：IP %d / 端口 %d / Web 服务 %d / 应用系统 %d / 关联资产 %d",
			len(res.Resolved.IPs), len(res.Ports), len(res.Services), len(appSystems), assetCount)
		summary["findings"] = exposureFindings
		summary["recon_only"] = true
		return "done", "done", "", summary
	}
	// 两阶段流水线：discover 任务不跑目录枚举/弱口令，留给 POC 阶段。
	// 旧单任务（phase=single）保持原有行为。
	if r.task.Phase != "discover" {
		// C1：目录枚举只在全量模式下跑（默认字典 + 少量扩展名，预算 90s/服务）。
		if n := r.runDirEnum(res.Services); n > 0 {
			summary["dir_entries"] = n
		}
		// 固定基线：Web 登录弱口令。放在 POC 匹配之前，模板命中与否都要跑。
		weakFound := r.runWeakPassBaseline(res.Services, appSystems, assets, summary)
		exposureFindings += weakFound
	}

	r.logf("match", "结合 %d 个 Web 服务的指纹匹配 POC", len(res.Services))
	services := res.Services
	for _, app := range appSystems {
		services = append(services, scanner.WebService{
			URL: app.URL, Host: app.Host, IP: app.IP, Port: app.Port, Scheme: app.Scheme,
			StatusCode: app.StatusCode, Title: app.Title, Server: app.Server,
			Technologies: app.Technologies, ContentLength: app.ContentLength,
		})
	}
	templates, templateIDs, err := r.selectTemplates(services)
	if err != nil {
		return "failed", "failed", err.Error(), summary
	}
	summary["templates"] = len(templates)
	if len(templates) == 0 {
		if r.task.Mode == "auto" {
			r.logf("match", "未匹配到可用的 POC 模板，扫描结束")
			summary["targets"] = 0
			summary["results"] = 0
			r.runInjectionBaseline(res.Services, appSystems, summary, nil)
			summary["findings"] = exposureFindings
			return "done", "done", "", summary
		}
		return "failed", "failed", "没有可执行的 POC 模板", summary
	}

	scanTargets := r.nucleiTargets(res, targets, appSystems)
	summary["targets"] = len(scanTargets)
	if len(scanTargets) == 0 {
		r.logf("scan", "未发现可扫描的 Web 服务或端口，扫描结束")
		summary["results"] = 0
		r.runInjectionBaseline(res.Services, appSystems, summary, nil)
		summary["findings"] = exposureFindings
		return "done", "done", "", summary
	}

	// D5：把「这一轮扫什么、切成哪些片」在一个事务里钉死。计划钉住模板 ID 与内容摘要、
	// 目标顺序与分片参数，之后中断/重启都能凭它重建，不必重跑资产发现。写不进去就失败：
	// 没有检查点的半途扫描会留下「扫过了」的假象，续扫时无从判断哪些片是空的。
	plan := newScanPlan(scanTargets, templates, templateIDs, res.Services, appSystems)
	runs := scanShardRuns(plan, templates)
	shards, err := r.saveScanPlan(plan, runs)
	if err != nil {
		return "failed", "failed", "建立续扫检查点失败，未发起 POC 扫描：" + err.Error(), summary
	}

	// 两阶段流水线：discover 任务到此为止。plan 已存进本任务，
	// run() 在 finish 后把 plan 复制给等候中的 POC 任务并激活它（blocked → queued）。
	if r.task.Phase == "discover" {
		r.logf("discover", "指纹完成：%d 个服务 × %d 个模板，计划已钉住，等待 POC 阶段入队", len(scanTargets), len(templates))
		return "done", "discover", "", summary
	}

	nucConc, nucRate := r.budget.clampNuclei(r.task.Concurrency, r.task.RateLimit)
	r.logf("scan", "开始 nuclei 扫描：%d 个 POC × %d 个目标（并发 %d，限速 %d/s），切成 %d 个分片",
		len(templates), len(scanTargets), nucConc, nucRate, len(runs))
	if nucConc != r.task.Concurrency || nucRate != r.task.RateLimit {
		r.logf("scan", "并发与限速已从任务设定的 %d / %d 收敛到 %d / %d：这一轮走的是受预算约束的隧道/代理通道",
			r.task.Concurrency, r.task.RateLimit, nucConc, nucRate)
	}
	r.setProgress("scan", map[string]any{
		"templates": len(templates), "targets": len(scanTargets), "shards": shardCounters(shards),
	})
	st := r.runNucleiStaged(runs, shards, assets)
	return r.finishStaged(plan, st, summary, exposureFindings)
}

// scanShardTemplates 是一片最多带多少条模板：太大则中断时白跑得多，太小则 nuclei 的
// 启动与模板编译成本占比高。400 在 1 万条的库上是 25 片。
const scanShardTemplates = 400

// scanShardUnits 是一片最多多少「模板 × 目标」请求单元。目标多时按目标再切，单片的
// 中断代价才有上界，授权/禁令检查也才有办法落到具体目标上（被打断的片重跑才不会牵连
// 整段模板）。
const scanShardUnits = 4000

// 续扫计划的阶段。只有 poc 阶段可续：postprocess 已经在库里排队了深挖任务，重放会
// 把同一批漏洞再深挖一遍。
const (
	scanPhasePOC         = "poc"
	scanPhasePostprocess = "postprocess"
	scanPhaseDone        = "done"
)

// scanPlan 是续扫所需的全部上下文：目标、被钉住的模板（ID + 内容摘要 + nuclei 模板名）、
// 分片参数与发现阶段的结果。发现阶段的服务/应用系统一并存下，续扫后的专项基线与深挖
// 才有输入。
type scanPlan struct {
	Phase         string               `json:"phase"`
	TemplateChunk int                  `json:"template_chunk"`
	UnitBudget    int                  `json:"unit_budget"`
	Targets       []string             `json:"targets"`
	TemplateIDs   []int64              `json:"template_ids"`
	TemplateKeys  []string             `json:"template_keys"`
	Digests       []string             `json:"digests"`
	Services      []scanner.WebService `json:"services"`
	Apps          []scanner.AppSystem  `json:"apps"`
}

func newScanPlan(targets []string, templates []scanner.NucleiTemplate, ids []int64, services []scanner.WebService, apps []scanner.AppSystem) scanPlan {
	p := scanPlan{
		Phase: scanPhasePOC, TemplateChunk: scanShardTemplates, UnitBudget: scanShardUnits,
		Targets: append([]string{}, targets...), TemplateIDs: append([]int64{}, ids...),
		TemplateKeys: make([]string, 0, len(templates)), Digests: make([]string, 0, len(templates)),
		Services: services, Apps: apps,
	}
	// 模板内容与 nuclei 模板名按同一条目写入，计划里的三个平行数组（ID / 模板名 / 摘要）
	// 因此天然对齐；selectTemplates 是一边走一边 append 的。
	for _, t := range templates {
		p.TemplateKeys = append(p.TemplateKeys, t.ID)
		sum := sha256.Sum256([]byte(t.Content))
		p.Digests = append(p.Digests, hex.EncodeToString(sum[:]))
	}
	return p
}

func (p scanPlan) JSON() string {
	raw, err := json.Marshal(p)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func parseScanPlan(raw string) (scanPlan, error) {
	var p scanPlan
	if strings.TrimSpace(raw) == "" {
		return p, fmt.Errorf("没有续扫计划（中断发生在 POC 分片阶段之前），请用「重跑」重新开始")
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return p, fmt.Errorf("续扫计划已损坏，无法解析：%v", err)
	}
	if p.Phase != scanPhasePOC {
		return p, fmt.Errorf("续扫计划停在 %q 阶段，只有 POC 分片阶段可以续跑；请用「重跑」重新开始", p.Phase)
	}
	if len(p.Targets) == 0 || len(p.TemplateIDs) == 0 || len(p.TemplateIDs) != len(p.TemplateKeys) || len(p.Digests) != len(p.TemplateIDs) {
		return p, fmt.Errorf("续扫计划不完整（目标 %d 个 / 模板 %d 个 / 摘要 %d 个），请用「重跑」重新开始",
			len(p.Targets), len(p.TemplateIDs), len(p.Digests))
	}
	if p.TemplateChunk <= 0 {
		p.TemplateChunk = scanShardTemplates
	}
	if p.UnitBudget <= 0 {
		p.UnitBudget = scanShardUnits
	}
	return p, nil
}

// scanShardRun 是一次 nuclei 调用的输入：第几段的哪几条模板、打哪几个目标。
type scanShardRun struct {
	ordinal   int
	chunk     int
	templates []scanner.NucleiTemplate
	targets   []string
}

// spec 是分片行的稳定身份。布局完全由「模板顺序 × 目标顺序 × 分片参数」决定，续扫时
// 重算一遍再与库内比对，就能发现中途有人改了 POC 库或目标清单。
func (s scanShardRun) spec() db.ScanShardSpec {
	return db.ScanShardSpec{Ordinal: s.ordinal, Chunk: s.chunk, Target: strings.Join(s.targets, ","), Templates: len(s.templates)}
}

// scanShardRuns 先按模板切段，再按「一段模板打多少目标」分组，使单片工作量不超过
// scanShardUnits。段在前、目标在后：模板是按危险等级排的，先让高危模板覆盖所有目标。
func scanShardRuns(p scanPlan, templates []scanner.NucleiTemplate) []scanShardRun {
	chunkSize := max(p.TemplateChunk, 1)
	units := max(p.UnitBudget, 1)
	runs := []scanShardRun{}
	ordinal := 0
	for off := 0; off < len(templates); off += chunkSize {
		end := min(off+chunkSize, len(templates))
		chunk := templates[off:end]
		group := max(units/len(chunk), 1)
		for toff := 0; toff < len(p.Targets); toff += group {
			targets := p.Targets[toff:min(toff+group, len(p.Targets))]
			runs = append(runs, scanShardRun{
				ordinal: ordinal, chunk: off / chunkSize,
				templates: chunk, targets: targets,
			})
			ordinal++
		}
	}
	return runs
}

// stagedScan 是分片阶段跑完后的账：聚合的 nuclei 输出、各状态片数与途中攒下的错误。
type stagedScan struct {
	run        scanner.NucleiRun
	findingIDs map[string]int64
	done       int
	failed     int
	skipped    int
	pending    int
	total      int
	retried    int
	denied     []string
	timedOut   bool
	canceled   bool
	err        error
}

// shardCounters 是界面要看的分片账：总数与四种状态各多少。形状在整轮里保持一致（一直是
// 个对象），页面上的「分片 x/n」才不会一会儿是数字、一会儿是对象。
func shardCounters(shards []db.ScanShard) map[string]any {
	out := map[string]any{"total": len(shards), "done": 0, "failed": 0, "skipped": 0, "pending": 0}
	for _, s := range shards {
		key := "pending"
		switch s.Status {
		case "done":
			key = "done"
		case "failed":
			key = "failed"
		case "skipped":
			key = "skipped"
		}
		out[key] = out[key].(int) + 1
	}
	return out
}

// counters 用的是执行器内存里的账（跑到哪算哪），finishStaged 用库里的进度行重算。
func (s *stagedScan) counters() map[string]any {
	return map[string]any{
		"total": s.total, "done": s.done, "failed": s.failed,
		"skipped": s.skipped, "pending": s.pending,
	}
}

func (s *stagedScan) absorb(part scanner.NucleiRun) {
	s.run.Results = append(s.run.Results, part.Results...)
	s.run.Chains += part.Chains
	s.run.Singles += part.Singles
	s.run.HeadlessSkipped += part.HeadlessSkipped
	s.run.Elapsed += part.Elapsed
	s.run.TemplateCount += part.TemplateCount
	s.run.RawTemplates += part.RawTemplates
	s.run.RawTargets += part.RawTargets
	s.run.TargetCount += part.TargetCount
}

// saveScanPlan 把计划与分片布局一次写进库，并返回当前进度行。
func (r *scanRun) saveScanPlan(p scanPlan, runs []scanShardRun) ([]db.ScanShard, error) {
	specs := make([]db.ScanShardSpec, 0, len(runs))
	for _, sr := range runs {
		specs = append(specs, sr.spec())
	}
	return r.pg.SaveScanPlan(r.task.ID, p.JSON(), specs)
}

// shardGuard 在执行一片之前重新问一遍平台策略。授权清单与资产禁令都是随时可改的，
// 一轮扫描（尤其是续扫）不能拿建任务时的旧答案去打已经被移出的目标；读不到策略时
// 按拒绝处理，与 guard 其它地方一致。
func (r *scanRun) shardGuard(targets []string) (deny, warn string) {
	pt, err := scanner.ParseTargets(targets)
	if err != nil {
		return "目标解析失败：" + err.Error(), ""
	}
	rules, err := r.pg.ListAssetInterceptRules()
	if err != nil {
		return "加载资产拦截规则失败：" + err.Error(), ""
	}
	if reason, blocked := scanTargetBlockReason(rules, pt); blocked {
		return "目标命中资产拦截规则：" + reason, ""
	}
	// 走与创建/执行同一套「任务即授权」判断（现场读资产禁令），口径不会分叉。
	return r.s.guardScanTargets(pt)
}

// runNucleiStaged 按布局逐片执行 nuclei，并把每片的结果当场落库、当场记进度：
//   - done 的片在续扫时跳过；
//   - 片内出错先原地重试一次，仍失败记 failed 并停手，留待续扫；
//   - 超时/取消不给当前片记 done（这一片没跑完，续扫整片重来，结果由唯一键去重）；
//   - 结果没写进库就不算片完成，检查点写库失败同样立刻停手；
//   - 目标被平台拒绝的片记 skipped，不连接、不假装扫过。
func (r *scanRun) runNucleiStaged(runs []scanShardRun, shards []db.ScanShard, assets *scanAssetIndex) *stagedScan {
	st := &stagedScan{run: scanner.NucleiRun{Results: []scanner.NucleiResult{}}, findingIDs: map[string]int64{}, total: len(runs)}
	byOrdinal := make(map[int]db.ScanShard, len(shards))
	for _, s := range shards {
		byOrdinal[s.Ordinal] = s
	}
	concurrency, rateLimit := r.budget.clampNuclei(r.task.Concurrency, r.task.RateLimit)
	opts := scanner.NucleiOptions{RateLimit: rateLimit, Concurrency: concurrency, Proxy: r.task.Proxy}

	for i, sr := range runs {
		if sh := byOrdinal[sr.ordinal]; sh.Status == "done" {
			st.done++
			r.logf("scan", "分片 %d/%d 已完成（模板 %d × 目标 %d，上次落库 %d 条），跳过",
				i+1, st.total, len(sr.templates), len(sr.targets), sh.Results)
			continue
		}
		if deny, warn := r.shardGuard(sr.targets); deny != "" {
			st.skipped++
			st.denied = append(st.denied, fmt.Sprintf("%s（分片 %d/%d）", deny, i+1, st.total))
			if err := r.pg.FinishScanShard(r.task.ID, sr.ordinal, "skipped", 0, deny); err != nil {
				st.err = errors.Join(st.err, fmt.Errorf("记录分片 %d 被拒失败: %w", i+1, err))
				return st
			}
			r.setProgress("scan", map[string]any{"shards": st.counters()})
			r.logf("guard", "分片 %d/%d 的目标被平台拒绝，未发起连接：%s", i+1, st.total, deny)
			continue
		} else if warn != "" {
			r.logf("guard", "%s", warn)
		}
		if err := r.pg.StartScanShard(r.task.ID, sr.ordinal); err != nil {
			st.err = errors.Join(st.err, fmt.Errorf("记录分片 %d 开始失败: %w", i+1, err))
			return st
		}

		outcome := r.executeShard(sr, opts, assets)
		st.absorb(outcome.part)
		r.mergeFindingIDs(st.findingIDs, outcome.findingIDs)
		if outcome.persistErr != nil {
			st.failed++
			st.err = errors.Join(st.err, outcome.persistErr)
			r.markShardFailed(sr.ordinal, i+1, st.total, outcome.persistErr.Error())
			return st
		}
		if outcome.part.Err != nil && r.ctx.Err() == nil && !outcome.part.TimedOut {
			// 单片失败先原地重试一次：临时文件、目标抖动不值得让整轮退回去重跑。
			r.logf("scan", "分片 %d/%d 失败（%v），重试一次", i+1, st.total, outcome.part.Err)
			st.retried++
			outcome = r.executeShard(sr, opts, assets)
			st.absorb(outcome.part)
			r.mergeFindingIDs(st.findingIDs, outcome.findingIDs)
			if outcome.persistErr != nil {
				st.failed++
				st.err = errors.Join(st.err, outcome.persistErr)
				r.markShardFailed(sr.ordinal, i+1, st.total, outcome.persistErr.Error())
				return st
			}
		}
		if outcome.part.TimedOut || r.ctx.Err() != nil {
			// 超时或取消：这一片没跑完，进度留在 pending，续扫时整片重来。
			st.pending++
			st.timedOut = st.timedOut || outcome.part.TimedOut
			st.canceled = r.ctx.Err() != nil
			return st
		}
		if outcome.part.Err != nil {
			st.failed++
			st.err = errors.Join(st.err, fmt.Errorf("分片 %d/%d：%s", i+1, st.total, nucleiErrorMessage(outcome.part)))
			r.markShardFailed(sr.ordinal, i+1, st.total, nucleiErrorMessage(outcome.part))
			return st
		}
		// done 只描述「 nuclei 跑完 + 结果落库 + 进度写库」三件事都成了；
		// 写进度失败也必须停手，否则下一片会踩在一个谎报的检查点上。
		if err := r.pg.FinishScanShard(r.task.ID, sr.ordinal, "done", outcome.stored, ""); err != nil {
			st.failed++
			st.err = errors.Join(st.err, fmt.Errorf("记录分片 %d 完成失败: %w", i+1, err))
			r.markShardFailed(sr.ordinal, i+1, st.total, err.Error())
			return st
		}
		st.done++
		r.setProgress("scan", map[string]any{"shards": st.counters()})
		r.logf("scan", "分片 %d/%d 完成：模板 %d × 目标 %d，新增结果 %d 条",
			i+1, st.total, len(sr.templates), len(sr.targets), outcome.stored)
	}
	return st
}

// shardOutcome 是一片跑完一次的结果。nuclei 的错误与落库的错误必须分开：前者可以让
// 上层重试一次，后者说明进度已经不可信，重试同一只会写坏库的路径没有意义。
type shardOutcome struct {
	part       scanner.NucleiRun
	stored     int
	findings   int
	findingIDs map[string]int64
	persistErr error
}

func (r *scanRun) executeShard(sr scanShardRun, opts scanner.NucleiOptions, assets *scanAssetIndex) shardOutcome {
	part := scanner.RunNuclei(r.ctx, sr.templates, sr.targets, opts)
	st, fd, ids, err := r.salvageResults(part.Results, assets)
	return shardOutcome{part: part, stored: st, findings: fd, findingIDs: ids, persistErr: err}
}

func (r *scanRun) markShardFailed(ordinal, index, total int, msg string) {
	if err := r.pg.FinishScanShard(r.task.ID, ordinal, "failed", 0, msg); err != nil {
		r.logf("scan", "记录分片 %d/%d 失败状态时又出错（不影响本轮结论）：%v", index, total, err)
	}
}

func (r *scanRun) mergeFindingIDs(dst, src map[string]int64) {
	for k, v := range src {
		dst[k] = v
	}
}

// shardProgressFromDB 给 summary 用：分片账以库内进度行为准，
// 执行器内存里的计数在中断时是不可信的。
func (r *scanRun) shardProgressFromDB() map[string]any {
	shards, err := r.pg.ListScanShards(r.task.ID)
	if err != nil {
		r.logf("scan", "读取分片进度失败（汇总里暂不显示分片数）：%v", err)
		return map[string]any{}
	}
	return shardCounters(shards)
}

// finishStaged 把分片阶段的结果换算成任务终态。首轮与续扫走同一段代码：两条路径给出
// 不同的「完成」定义，是断点续扫最容易骗人的地方。
func (r *scanRun) finishStaged(p scanPlan, st *stagedScan, summary map[string]any, exposureFindings int) (string, string, string, map[string]any) {
	summary["nuclei_elapsed_ms"] = st.run.Elapsed.Milliseconds()
	summary["shards"] = r.shardProgressFromDB()
	if st.run.Chains > 0 {
		r.logf("scan", "链式模板 %d 条降为并发 %d 执行（多步 POC 会改写会话/上传目录，全并发会互相覆盖结果），单发模板 %d 条按并发 %d 执行",
			st.run.Chains, scanner.StatefulChainConcurrency, st.run.Singles, r.task.Concurrency)
	}
	if st.run.RawTargets > 0 {
		r.logf("scan", "非 Web 端口目标 %d 个仅用 network/javascript/ssl 类 POC 直接探测（%d 条模板），HTTP POC 不再包装原始端口",
			st.run.RawTargets, st.run.RawTemplates)
	}
	if st.run.HeadlessSkipped > 0 {
		r.logf("scan", "跳过 %d 条 headless 浏览器模板（需 -headless 与浏览器，扫描镜像未提供，不影响其余 POC）", st.run.HeadlessSkipped)
	}

	// 结果/发现数一律按库内实际行数重算：分片被中断后整片重跑，重复行会被唯一键吃掉，
	// 用「本轮 persistResults 返回值」累加会少算，报出来的数字就对不上台账。
	stored, pocFindings, cerr := r.pg.ScanPOCResultCounts(r.task.ID, p.TemplateKeys)
	if cerr != nil {
		r.logf("scan", "按库内行数重算结果统计失败，改用本轮累加值：%v", cerr)
		stored, pocFindings = len(st.run.Results), len(st.findingIDs)
	}
	summary["results"] = stored
	summary["findings"] = pocFindings + exposureFindings
	r.setProgress("scan", map[string]any{"results": stored, "findings": pocFindings + exposureFindings, "shards": summary["shards"]})

	// 顺序有讲究：超时是「有期限的中断」，文案要带上分片进度，放在通用中断之前。
	if st.timedOut {
		r.logf("scan", "nuclei 执行超时（%ds），保留已产出的结果", r.task.TimeoutSeconds)
		// 超时要分开报「POC 结果 / 发现」和「这一轮已经入库的其它产出」。只写前两者的
		// 数字（超时轮常常是 0），会让人以为连应用层探测和目录枚举也没做，而那些行
		// 确实已经在库里、可以直接接着看。
		return "failed", "failed", fmt.Sprintf(
			"扫描超时（%ds）：POC 结果 %d 条、发现 %d 条；本轮已入库的还有应用层系统 %d 个、目录入口 %d 条。"+
				"分片进度已保留（完成 %d/%d），可「续扫」只跑剩余分片",
			r.task.TimeoutSeconds, stored, pocFindings+exposureFindings,
			summaryInt(summary, "app_systems"), summaryInt(summary, "dir_entries"),
			summaryValue(summary, "shards", "done"), summaryValue(summary, "shards", "total")), summary
	}
	if st.canceled {
		return r.aborted("扫描已中断", summary)
	}
	// 只要还有片没跑完（失败、或因任何原因没得出结论），一律不算完成：done 的含义是
	// 「计划里的每片都对每个目标都跑过了」，缺一票就不是。
	if st.err != nil || st.failed > 0 || st.pending > 0 {
		msg := st.err
		if msg == nil {
			msg = fmt.Errorf("有 %d 个分片执行失败", st.failed)
		}
		return "failed", "failed", fmt.Sprintf(
			"POC 分片未全部完成（完成 %d / 失败 %d / 未跑完 %d / 共 %d）：%v；已完成分片的进度已保留，可「续扫」只跑剩余分片",
			st.done, st.failed, st.pending, st.total, msg), summary
	}

	// 全部片跑完：先切阶段，再做只该做一次的收尾。中途失败时 phase 停在 postprocess，
	// 续扫条件不再成立——重放这段会把同一批漏洞再深挖一遍。
	if err := r.postProcess(p, summary); err != nil {
		return "failed", "failed", err.Error(), summary
	}
	warnings := []string{}
	if st.skipped > 0 {
		r.logf("guard", "%d 个分片的目标被平台拒绝，本轮未对其发起连接", st.skipped)
		warnings = append(warnings, fmt.Sprintf("有 %d 个分片因平台策略未执行（目标被拒绝）：%s",
			st.skipped, truncateText(strings.Join(st.denied, "；"), 300)))
	}
	if st.retried > 0 {
		r.logf("scan", "其中 %d 个分片首次执行失败、重试后完成", st.retried)
		warnings = append(warnings, fmt.Sprintf("%d 个分片首次执行失败、重试后完成", st.retried))
	}
	r.logf("scan", "扫描完成：%d 条结果（库内实际），%d 条写入发现", stored, pocFindings)
	return "done", "done", strings.Join(warnings, "；"), summary
}

// postProcess 在全部 POC 分片跑完后执行自动深挖与 SQL/XSS 专项基线。命中从库里恢复
// 而不是用内存里的结果：续扫时前面若干片是上一次跑的，内存里根本没有那些命中，只数本轮
// 新命中的话，首轮中断前扫出来的高危漏洞就永远不会被深挖。
func (r *scanRun) postProcess(p scanPlan, summary map[string]any) error {
	if err := r.pg.SetScanPlanPhase(r.task.ID, scanPhasePostprocess); err != nil {
		return fmt.Errorf("记录扫描阶段失败（为避免重复排队深挖已停手）: %w", err)
	}
	if r.ctx.Err() != nil {
		return fmt.Errorf("扫描已中断，POC 已全部跑完但深挖与专项基线未执行；请用「重跑」重新开始")
	}
	// 纯 POC 漏扫（poc_run 队列）的口径到「完成入库」为止：不自动排队深度利用与
	// SQL/XSS 专项验证。一次可以排进上千个目标，再自动派生深挖任务会把资源打满，
	// 而用户此刻要的只是「这批 POC 在这些目标上命中了什么」。需要深挖时从发现页发起。
	if !r.autoPostProcessEnabled() {
		r.logf("finalize", "纯 POC 漏扫任务：命中已入库，不自动排队深度利用/专项验证")
		if err := r.pg.SetScanPlanPhase(r.task.ID, scanPhaseDone); err != nil {
			return fmt.Errorf("收尾阶段写回扫描计划失败: %w", err)
		}
		return nil
	}
	hits, findingIDs, err := r.restorePOCHits(p)
	if err != nil {
		return fmt.Errorf("恢复 POC 命中失败（无法安排深挖）: %w", err)
	}
	covered := r.autoExploit(hits, findingIDs, summary)
	// 固定基线：SQL/XSS 参数位置由页面枚举得出，nuclei 有没有命中都要交给工具判定。
	r.runInjectionBaseline(p.Services, p.Apps, summary, covered)
	// 逻辑漏洞基线：自动读 JS、拼接接口，做未授权/越权/认证绕过/无害上传的全自动判定。
	r.runLogicVulnBaseline(p.Services, p.Apps, summary)
	if err := r.pg.SetScanPlanPhase(r.task.ID, scanPhaseDone); err != nil {
		return fmt.Errorf("收尾阶段写回扫描计划失败: %w", err)
	}
	return nil
}

// autoPostProcessEnabled 决定这条任务跑完 POC 后要不要自动派生深度利用/专项验证。
// 自动化漏扫与两阶段流水线保持原行为；纯 POC 漏扫队列不做。
func (r *scanRun) autoPostProcessEnabled() bool {
	if r == nil || r.task == nil {
		return true
	}
	return r.task.QueueClass != db.ScanQueueClassPocRun
}

// restorePOCHits 把本轮 POC 阶段写进库的命中还原成执行器要用的类型化结果，并按同样的
// 键恢复「命中 → 发现编号」索引。
//
// 还原不出完整报文：结果行的 raw 有意丢掉 request/response（正文挂在发现条目上），
// 所以注入点走 nuclei 一直在给的 curl 命令还原——这与「nuclei 只对部分命中打印 raw」
// 时的现场行为是同一条路径，不是续扫特有的降级。
func (r *scanRun) restorePOCHits(p scanPlan) ([]scanner.NucleiResult, map[string]int64, error) {
	rows, err := r.pg.ListScanTaskPOCHits(r.task.ID, p.TemplateKeys)
	if err != nil {
		return nil, nil, err
	}
	findingIDs := map[string]int64{}
	out := make([]scanner.NucleiResult, 0, len(rows))
	for _, row := range rows {
		res := scanner.NucleiResultFromEvent(row.Raw)
		if res.TemplateID == "" {
			res.TemplateID = row.TemplateID
		}
		if res.Name == "" {
			res.Name = row.Name
		}
		if res.Severity == "" {
			res.Severity = strings.ToLower(row.Severity)
		}
		if res.Host == "" {
			res.Host = row.Host
		}
		if res.MatchedAt == "" {
			res.MatchedAt = row.MatchedAt
		}
		if res.Type == "" {
			res.Type = row.Type
		}
		if res.Curl == "" {
			res.Curl = row.Curl
		}
		if len(res.Extracted) == 0 {
			res.Extracted = row.Extracted
		}
		key := scanResultKey(res)
		if row.FindingID != nil && *row.FindingID > 0 {
			findingIDs[key] = *row.FindingID
		}
		out = append(out, res)
	}
	r.logf("auto", "从台账恢复 %d 条 POC 命中（含续扫前已完成的分片），据此安排深挖与专项验证", len(out))
	return out, findingIDs, nil
}

// executeResume 从分片断点继续：不重跑资产发现、应用层发现与目录枚举（那些行已在台账
// 里），只补未完成的 POC 分片，然后照常做一次收尾。
// probeWebServices 对精确 URL 做一次轻量 HTTP 探测（不扫端口），
// 返回可用于 POC 模板匹配的 WebService（含 title/server/技术栈）。
// 并发受限、单个失败跳过：一个 URL 打不开不该让整批 POC 任务失败。
func (r *scanRun) probeWebServices(targets []scanner.Target) ([]scanner.WebService, error) {
	prober := scanner.NewProberWithProxy(8*time.Second, r.task.Proxy)
	conc := r.budget.clampProbes(32)
	if conc <= 0 || conc > 64 {
		conc = 32
	}
	sem := make(chan struct{}, conc)
	var mu sync.Mutex
	out := make([]scanner.WebService, 0, len(targets))
	var wg sync.WaitGroup
	for _, t := range targets {
		raw := strings.TrimSpace(t.Raw)
		if raw == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(rawURL string) {
			defer wg.Done()
			defer func() { <-sem }()
			ws, err := prober.Probe(r.ctx, rawURL, "")
			if err != nil || ws == nil || ws.StatusCode == 0 {
				return
			}
			mu.Lock()
			out = append(out, *ws)
			mu.Unlock()
		}(raw)
	}
	wg.Wait()
	return out, nil
}

// executeDirectPOC 是「只做 POC 漏扫」路径：目标已是精确 URL（含端口/路径），
// 跳过端口扫描与资产图构建，只做一次轻量 HTTP 探测拿服务/技术栈，
// 据此选 POC 模板并跑 nuclei。用于批量 URL 清单的纯 POC 场景。
func (r *scanRun) executeDirectPOC(targets []scanner.Target, summary map[string]any) (status, stage, errMsg string, out map[string]any) {
	r.logf("discover", "纯 POC 模式：%d 个目标 URL，跳过端口扫描，做轻量探测", len(targets))
	services, err := r.probeWebServices(targets)
	if err != nil {
		return "failed", "failed", "轻量探测失败: " + err.Error(), summary
	}
	summary["services"] = len(services)
	r.setProgress("discover", map[string]any{"services": len(services)})
	if len(services) == 0 {
		r.logf("discover", "目标全部不可达（无 HTTP 响应），扫描结束")
		return "done", "done", "", summary
	}
	templates, templateIDs, err := r.selectTemplates(services)
	if err != nil {
		return "failed", "failed", err.Error(), summary
	}
	summary["templates"] = len(templates)
	if len(templates) == 0 {
		r.logf("match", "未匹配到可用的 POC 模板，扫描结束")
		return "done", "done", "", summary
	}
	// 纯 POC 模式的 targets 就是服务 URL 本身。
	urlTargets := make([]string, 0, len(services))
	for _, svc := range services {
		urlTargets = append(urlTargets, svc.URL)
	}
	parsed, err := scanner.ParseTargets(urlTargets)
	if err != nil {
		return "failed", "failed", err.Error(), summary
	}
	plan := newScanPlan(urlTargets, templates, templateIDs, services, nil)
	runs := scanShardRuns(plan, templates)
	shards, err := r.saveScanPlan(plan, runs)
	if err != nil {
		return "failed", "failed", "建立续扫检查点失败：" + err.Error(), summary
	}
	summary["targets"] = len(parsed)
	nucConc, nucRate := r.budget.clampNuclei(r.task.Concurrency, r.task.RateLimit)
	r.logf("scan", "开始 nuclei 扫描：%d 个 POC × %d 个目标（并发 %d，限速 %d/s）",
		len(templates), len(parsed), nucConc, nucRate)
	r.setProgress("scan", map[string]any{"templates": len(templates), "targets": len(parsed), "shards": shardCounters(shards)})
	// 2026-12-18：纯 POC 模式也登记并关联资产——否则命中只落成没有资产的发现，
	// 报告与资产台账对不上，「目标 → 测绘 → 指纹 → POC → 漏扫 → 入库」这条链就断在这里。
	assets, linked := r.registerDirectPOCAssets(services)
	summary["assets"] = linked
	st := r.runNucleiStaged(runs, shards, assets)
	return r.finishStaged(plan, st, summary, 0)
}

// registerDirectPOCAssets 把轻量探测到的 Web 服务登记为资产并关联到本任务，
// 同时建立命中归属索引：命中 findings 因此能挂到具体资产上。
func (r *scanRun) registerDirectPOCAssets(services []scanner.WebService) (*scanAssetIndex, int) {
	idx := newScanAssetIndex()
	linked := 0
	for _, svc := range services {
		status := svc.StatusCode
		length := svc.ContentLength
		// 统一归并：Web 资产登记到 http(s)://IP:端口 根地址
		assetURL := svc.URL
		if svc.IP != "" && svc.Port > 0 {
			scheme := "http"
			if svc.Scheme == "https" {
				scheme = "https"
			}
			assetURL = fmt.Sprintf("%s://%s:%d", scheme, scanner.StripHostPort(svc.IP), svc.Port)
		}
		id, err := r.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           assetURL,
			Technologies:  svc.Technologies,
			StatusCode:    &status,
			ContentLength: &length,
			PageTitle:     svc.Title,
			IP:            svc.IP,
		})
		if err != nil {
			r.logf("discover", "写入 Web 资产失败 %s: %v", assetURL, err)
			continue
		}
		idx.addService(assetURL, id)
		note := ""
		if svc.Server != "" {
			note = "Server: " + svc.Server
		}
		if err := r.pg.AddScanTaskAsset(r.task.ID, db.ScanTaskAsset{
			AssetID: id, AssetType: "service", Host: svc.Host, URL: assetURL, Note: note,
			StatusCode: &status, PageTitle: svc.Title, Technologies: svc.Technologies,
		}); err != nil {
			r.logf("discover", "关联 Web 资产失败 %s: %v", svc.URL, err)
			continue
		}
		linked++
	}
	if linked > 0 {
		r.logf("discover", "纯 POC 模式登记并关联 %d 个 Web 资产", linked)
	}
	return idx, linked
}

func (r *scanRun) executeResume(summary map[string]any) (status, stage, errMsg string, out map[string]any) {
	fail := func(format string, args ...any) (string, string, string, map[string]any) {
		msg := fmt.Sprintf(format, args...)
		r.logf("scan", "续扫失败：%s", msg)
		return "failed", "failed", msg, summary
	}
	// 发现阶段的产出全部保留：续扫只补 POC，那些行仍然代表这一轮的资产与应用层结论。
	for k, v := range r.task.Summary {
		if _, ok := summary[k]; !ok {
			summary[k] = v
		}
	}
	plan, err := parseScanPlan(r.task.Plan)
	if err != nil {
		return fail("%v", err)
	}
	templates, err := r.pinnedTemplates(plan)
	if err != nil {
		return fail("%v", err)
	}
	// 续扫前重新问一遍策略：中断期间授权清单可能被改过，整批目标都不再允许时一条连接也不该发。
	if deny, warn := r.shardGuard(plan.Targets); deny != "" {
		return fail("目标被平台拒绝，未发起续扫：%s", deny)
	} else if warn != "" {
		r.logf("guard", "%s", warn)
	}
	assets, err := r.resumeAssetIndex()
	if err != nil {
		return fail("重建资产索引失败：%v", err)
	}
	// 两阶段流水线：弱口令与目录枚举属于 POC 阶段，在这里补跑（发现阶段不再跑）。
	if r.task.Phase == "poc" {
		services := plan.Services
		for _, app := range plan.Apps {
			services = append(services, scanner.WebService{
				URL: app.URL, Host: app.Host, IP: app.IP, Port: app.Port, Scheme: app.Scheme,
				StatusCode: app.StatusCode, Title: app.Title, Server: app.Server,
				Technologies: app.Technologies, ContentLength: app.ContentLength,
			})
		}
		if n := r.runDirEnum(services); n > 0 {
			summary["dir_entries"] = n
		}
		weakFound := r.runWeakPassBaseline(services, plan.Apps, assets, summary)
		summary["exposure_findings"] = summaryInt(summary, "exposure_findings") + weakFound
	}
	runs := scanShardRuns(plan, templates)
	shards, err := r.saveScanPlan(plan, runs)
	if err != nil {
		if errors.Is(err, db.ErrScanLayoutChanged) {
			return fail("%v", err)
		}
		return fail("校验续扫检查点失败：%v", err)
	}
	counters := shardCounters(shards)
	toBeRun := len(shards) - counters["done"].(int)
	r.logf("scan", "续扫：目标 %d 个 · 模板 %d 个 · 分片 %d 个（已完成 %d 个 · 待跑 %d 个）",
		len(plan.Targets), len(templates), len(shards), counters["done"].(int), toBeRun)
	r.setProgress("scan", map[string]any{"templates": len(templates), "targets": len(plan.Targets), "shards": counters})
	st := r.runNucleiStaged(runs, shards, assets)
	exposure := summaryInt(summary, "exposure_findings") + summaryInt(summary, "weak_pass_found")
	return r.finishStaged(plan, st, summary, exposure)
}

// pinnedTemplates 按计划里钉住的模板 ID 与内容摘要重建模板。POC 被删除、停用或改过内容
// 都直接拒绝续扫：布局是按上一轮的模板清单算的，模板一变「哪些片扫过了」就不再成立，
// 把旧进度和新模板拼起来会谎报覆盖面。
func (r *scanRun) pinnedTemplates(p scanPlan) ([]scanner.NucleiTemplate, error) {
	pocs, err := r.pg.POCTemplatesByIDs(p.TemplateIDs)
	if err != nil {
		return nil, fmt.Errorf("读取续扫模板失败：%v", err)
	}
	byID := make(map[int64]db.POCTemplate, len(pocs))
	for _, item := range pocs {
		byID[item.ID] = item
	}
	changed, missing := 0, 0
	templates := make([]scanner.NucleiTemplate, 0, len(p.TemplateIDs))
	for i, id := range p.TemplateIDs {
		item, ok := byID[id]
		if !ok || strings.TrimSpace(item.Content) == "" {
			missing++
			continue
		}
		sum := sha256.Sum256([]byte(item.Content))
		if item.TemplateID != p.TemplateKeys[i] || hex.EncodeToString(sum[:]) != p.Digests[i] {
			changed++
			continue
		}
		templates = append(templates, scanner.NucleiTemplate{ID: item.TemplateID, Content: item.Content})
	}
	if missing > 0 || changed > 0 {
		return nil, fmt.Errorf("续扫计划里的 POC 已不可用：%d 条被删除或停用、%d 条内容已改动。"+
			"半旧半新的进度拼不成一次可信的扫描，请用「重跑」重新开始", missing, changed)
	}
	if len(templates) == 0 {
		return nil, fmt.Errorf("续扫计划里没有可执行的 POC")
	}
	return templates, nil
}

// resumeAssetIndex 用本轮台账重建「URL → 资产」索引，命中写发现时才能挂回正确资产。
// 读不到就失败：把发现挂到空资产上比不写发现更难追查。
func (r *scanRun) resumeAssetIndex() (*scanAssetIndex, error) {
	assets := newScanAssetIndex()
	rows, err := r.pg.ListScanTaskAssets(r.task.ID, 2000)
	if err != nil {
		return nil, err
	}
	for _, a := range rows {
		if strings.TrimSpace(a.URL) != "" {
			assets.addService(a.URL, a.AssetID)
		} else {
			assets.addOtherService(a.Host, 0, a.AssetID)
		}
	}
	return assets, nil
}

func (r *scanRun) aborted(errMsg string, summary map[string]any) (string, string, string, map[string]any) {
	// 能不能续扫不靠猜：以库里的检查点为准（CanResume 由计划的 phase 算出）。给一条
	// 「可以续扫」的提示而实际没有检查点，比不给提示更坏。
	st, err := r.pg.GetScanTask(r.task.ID)
	resumeHint := ""
	if err == nil && st.CanResume {
		resumeHint = "；POC 分片进度已保留，可「续扫」只跑剩余分片"
	}
	if err == nil && st.Status == "canceled" {
		return "canceled", "canceled", "已手动停止" + resumeHint, summary
	}
	if errors.Is(r.ctx.Err(), context.DeadlineExceeded) {
		// 中断可能发生在探测阶段之后：这一轮已经入库的结果与发现要照 summary 报出来，
		// 否则超时文案只说「扫描超时」，看不出还有东西可查。
		return "failed", "failed", fmt.Sprintf("扫描超时（%ds）：结果 %d 条、发现 %d 条；应用层系统 %d 个、目录入口 %d 条已入库%s",
			r.task.TimeoutSeconds, summaryInt(summary, "results"), summaryInt(summary, "findings"),
			summaryInt(summary, "app_systems"), summaryInt(summary, "dir_entries"), resumeHint), summary
	}
	return "failed", "failed", errMsg + resumeHint, summary
}

// summaryInt reads a counter out of the run summary; absent means zero.
func summaryInt(summary map[string]any, key string) int {
	switch v := summary[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}

// summaryValue 从 summary 的嵌套 map（分片进度就是）里取一个计数。
func summaryValue(summary map[string]any, path ...string) int {
	var cur any = summary
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return 0
		}
		cur = m[key]
	}
	switch v := cur.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}

func nucleiErrorMessage(run scanner.NucleiRun) string {
	if run.Err == nil {
		return ""
	}
	detail := strings.TrimSpace(run.Stderr)
	if i := strings.LastIndex(detail, "\n"); i >= 0 {
		detail = detail[i+1:]
	}
	if len(detail) > 300 {
		detail = detail[:300]
	}
	if detail != "" {
		return "nuclei 执行失败: " + detail
	}
	return "nuclei 执行失败: " + run.Err.Error()
}

// filterBlockedTargets 逐个过滤掉命中资产拦截规则的目标（含 CIDR 展开），
// 返回保留的目标与被拦下的原因列表。用于「发现型」目标（如子域名测绘）并入前的
// 二次拦截：这类目标不是用户显式指定的，命中禁令时跳过它本身而非拒绝整单。
func filterBlockedTargets(rules []db.AssetInterceptRule, targets []scanner.Target) (kept []scanner.Target, blocked []string) {
	kept = make([]scanner.Target, 0, len(targets))
	blocked = make([]string, 0)
	for _, t := range targets {
		if reason, hit := scanTargetBlockReason(rules, []scanner.Target{t}); hit {
			blocked = append(blocked, reason)
			continue
		}
		kept = append(kept, t)
	}
	return kept, blocked
}

// scanTargetBlockReason enforces the global asset blocklist before any packet is
// sent. CIDR blocks are expanded (<=256 addresses) and checked per address.
func scanTargetBlockReason(rules []db.AssetInterceptRule, targets []scanner.Target) (string, bool) {
	for _, t := range targets {
		if t.Kind == scanner.KindCIDR {
			ips, err := cidrIPs(t.Host)
			if err != nil {
				continue
			}
			for _, ip := range ips {
				if rule, value, ok := db.MatchAssetInterceptRules(rules, nil, []string{ip}, nil); ok {
					return fmt.Sprintf("%s（网段内 %s，%s）", t.Raw, value, rule.Reason()), true
				}
			}
			continue
		}
		domains, ips, urls := t.InterceptCandidates()
		if rule, value, ok := db.MatchAssetInterceptRules(rules, domains, ips, urls); ok {
			return fmt.Sprintf("%s（%s）", value, rule.Reason()), true
		}
	}
	return "", false
}

func cidrIPs(raw string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(raw)
	if err != nil {
		return nil, err
	}
	base := ip.Mask(ipnet.Mask).To4()
	if base == nil {
		return nil, fmt.Errorf("仅支持 IPv4 CIDR")
	}
	out := []string{}
	for cur := append(net.IP(nil), base...); ipnet.Contains(cur); incIP(cur) {
		out = append(out, cur.String())
		if len(out) > 65536 {
			break
		}
	}
	return out, nil
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

type scanAssetIndex struct {
	byURL      map[string]int64
	byHost     map[string]int64
	byIP       map[string]int64
	byHostPort map[string]int64
}

func newScanAssetIndex() *scanAssetIndex {
	return &scanAssetIndex{
		byURL:      map[string]int64{},
		byHost:     map[string]int64{},
		byIP:       map[string]int64{},
		byHostPort: map[string]int64{},
	}
}

func hostPortKey(host string, port int) string {
	return strings.ToLower(host) + "|" + strconv.Itoa(port)
}

func (idx *scanAssetIndex) addService(rawURL string, id int64) {
	idx.byURL[normalizeScanURL(rawURL)] = id
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	if h := strings.ToLower(u.Host); h != "" {
		idx.byHost[h] = id
	}
	port := 0
	if u.Port() != "" {
		port, _ = strconv.Atoi(u.Port())
	} else if u.Scheme == "https" {
		port = 443
	} else if u.Scheme == "http" {
		port = 80
	}
	if h := strings.ToLower(u.Hostname()); h != "" && port > 0 {
		idx.byHost[h] = id
		idx.byHostPort[hostPortKey(h, port)] = id
	}
}

func (idx *scanAssetIndex) addOtherService(host string, port int, id int64) {
	if host != "" && port > 0 {
		idx.byHostPort[hostPortKey(host, port)] = id
	}
}

// longestPathPrefix finds the most specific indexed URL whose path is a prefix
// of the given URL (same origin), so findings deep under an app-layer system
// ("/admin/users.php") link to that system ("/admin") before any host-level
// fallback. Only URLs that actually carry a path participate.
func (idx *scanAssetIndex) longestPathPrefix(normalized string) int64 {
	if normalized == "" {
		return 0
	}
	best := 0
	var bestID int64
	for key, id := range idx.byURL {
		if id <= 0 {
			continue
		}
		schemeEnd := strings.Index(key, "://")
		if schemeEnd < 0 {
			continue
		}
		if strings.Index(key[schemeEnd+3:], "/") < 0 {
			continue // origin-only URL: no path prefix to offer
		}
		if !strings.HasPrefix(normalized, key) {
			continue
		}
		rest := normalized[len(key):]
		if rest != "" && !strings.HasPrefix(rest, "/") && !strings.HasPrefix(rest, "?") {
			continue // "/admi" must not match "/admin"
		}
		if len(key) > best {
			best = len(key)
			bestID = id
		}
	}
	return bestID
}

func (idx *scanAssetIndex) idsFor(matchedAt, host string) []int64 {
	seen := map[int64]bool{}
	out := []int64{}
	add := func(id int64) {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if id := idx.byURL[normalizeScanURL(matchedAt)]; id > 0 {
		add(id)
	}
	// 应用层系统按路径前缀归属：/admin 下任何深度的命中都应挂到 /admin 这个
	// 系统资产上，而不是整台主机。取最长匹配前缀。
	if id := idx.longestPathPrefix(normalizeScanURL(matchedAt)); id > 0 {
		add(id)
	}
	candidates := []string{strings.ToLower(host)}
	if u, err := url.Parse(matchedAt); err == nil && u.Host != "" {
		candidates = append(candidates, strings.ToLower(u.Host), strings.ToLower(u.Hostname()))
	}
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		candidates = append(candidates, strings.ToLower(u.Host), strings.ToLower(u.Hostname()))
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if id := idx.byHost[c]; id > 0 {
			add(id)
		}
		// host:port candidates link both HTTP and non-HTTP service assets.
		if hostname, port, ok := splitHostPortLoose(c); ok {
			if id := idx.byHostPort[hostPortKey(hostname, port)]; id > 0 {
				add(id)
			}
		}
		if parsed, err := url.Parse("//" + c); err == nil {
			hostname := parsed.Hostname()
			if id := idx.byHost[hostname]; id > 0 {
				add(id)
			}
			if ip := net.ParseIP(hostname); ip != nil {
				if id := idx.byIP[ip.String()]; id > 0 {
					add(id)
				}
			}
		}
	}
	return out
}

// splitHostPortLoose parses "host:port" and also tolerates a missing scheme or
// bracketed IPv6 without a port (returns ok=false in that case).
func splitHostPortLoose(raw string) (string, int, bool) {
	raw = strings.TrimPrefix(raw, "//")
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return "", 0, false
	}
	return host, port, true
}

func normalizeScanURL(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), "/")
}

// intranetTunnelIdentity maps an endpoint the platform reached on its own machine
// back to the internal host a live tunnel puts behind it. Port-forward tunnels
// listen on a local address, so a through-the-tunnel scan discovers 127.0.0.1 and
// used to register it as an intranet asset: the ledger fills with the platform's
// own address, reports show phantom hosts, and the next scan of that asset
// attacks Jingwei itself. ok=false means no tunnel explains the local port, so the
// endpoint is not this scan's business at all and must not be persisted.
func intranetTunnelIdentity(pg *db.DB, host string, port int) (string, int, bool) {
	if !intranetHostIsLocal(host) {
		return host, port, true
	}
	if port <= 0 {
		return "", 0, false
	}
	t, err := pg.LiveIntranetTunnelByListen(host, port)
	if err != nil || t == nil {
		return "", 0, false
	}
	remote := strings.TrimSpace(t.RemoteHost)
	if remote == "" {
		return "", 0, false
	}
	if t.RemotePort > 0 {
		return remote, t.RemotePort, true
	}
	return remote, port, true
}

// rewriteScanURL points a discovered URL at the internal identity behind a tunnel
// listener, keeping the scheme, path and query intact.
func rewriteScanURL(raw, host string, port int) string {
	u, err := url.Parse(raw)
	if err != nil || host == "" || u.Scheme == "" || u.Host == "" {
		return raw
	}
	newHost := net.JoinHostPort(host, strconv.Itoa(port))
	if (u.Scheme == "http" && port == 80) || (u.Scheme == "https" && port == 443) {
		newHost = host
	}
	u.Host = newHost
	return u.String()
}

// remapTunnelledDiscovery rewrites the endpoints a proxied scan saw on its own
// machine into the internal identities behind the tunnels, and drops the local
// addresses no tunnel explains. It also returns alias keys (listener → internal)
// so findings recorded against the address actually requested still resolve to
// the asset stored under the internal identity.
func (r *scanRun) remapTunnelledDiscovery(res *scanner.DiscoverResult) (*scanner.DiscoverResult, map[string]string) {
	if res == nil || res.Resolved == nil || strings.TrimSpace(r.task.Proxy) == "" {
		return res, nil
	}
	aliases := map[string]string{}
	out := &scanner.DiscoverResult{PortList: res.PortList}
	ips := []string{}
	seenIP := map[string]bool{}
	pushIP := func(ip string) {
		if ip != "" && !seenIP[ip] {
			seenIP[ip] = true
			ips = append(ips, ip)
		}
	}
	mapped, dropped := 0, 0
	for _, ip := range res.Resolved.IPs {
		if intranetHostIsLocal(ip) {
			// 本机 IP 只在带端口时才可归属；端口循环会把真实内网身份补进来。
			dropped++
			continue
		}
		pushIP(ip)
	}
	for _, pf := range res.Ports {
		host, port, ok := intranetTunnelIdentity(r.pg, pf.IP, pf.Port)
		if !ok {
			dropped++
			r.logf("discover", "跳过本机端口 %s:%d（%s）：没有登记在册的隧道承载它，不写资产以免把平台自身记成内网目标",
				pf.IP, pf.Port, pf.Service)
			continue
		}
		if host != pf.IP {
			mapped++
			aliases[hostPortKey(pf.IP, pf.Port)] = hostPortKey(host, port)
		}
		rewritten := pf
		rewritten.IP, rewritten.Port = host, port
		pushIP(host)
		out.Ports = append(out.Ports, rewritten)
	}
	for _, svc := range res.Services {
		host, port, ok := intranetTunnelIdentity(r.pg, svc.IP, svc.Port)
		if !ok {
			dropped++
			r.logf("discover", "跳过本机 Web 服务 %s：没有登记在册的隧道承载它", svc.URL)
			continue
		}
		rewritten := svc
		if host != svc.IP {
			mapped++
			newURL := rewriteScanURL(svc.URL, host, port)
			aliases[normalizeScanURL(svc.URL)] = normalizeScanURL(newURL)
			rewritten.URL = newURL
			rewritten.Host = net.JoinHostPort(host, strconv.Itoa(port))
			rewritten.IP, rewritten.Port = host, port
		}
		pushIP(rewritten.IP)
		out.Services = append(out.Services, rewritten)
	}
	out.Resolved = &scanner.Resolved{IPs: ips, Domains: res.Resolved.Domains}
	for ip, domains := range res.Resolved.DomainsByIP {
		if intranetHostIsLocal(ip) {
			continue
		}
		if out.Resolved.DomainsByIP == nil {
			out.Resolved.DomainsByIP = map[string][]string{}
		}
		out.Resolved.DomainsByIP[ip] = domains
	}
	if mapped > 0 || dropped > 0 {
		r.logf("discover", "隧道扫描地址归位：%d 个本机端点已按内网身份登记，%d 个无法归属的本机端点未写入资产", mapped, dropped)
	}
	return out, aliases
}

// honeypotThreshold 读取蜜罐判定阈值（单 IP 开放端口数超过即判蜜罐），默认 1000。
func (r *scanRun) honeypotThreshold() int {
	const def = 1000
	if r.pg == nil {
		return def
	}
	v, ok, err := r.pg.GetSetting("scan_honeypot_port_threshold")
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return def
	}
	return n
}

func (r *scanRun) persistDiscovery(res *scanner.DiscoverResult) (*scanAssetIndex, int, int) {
	idx := newScanAssetIndex()
	res, discoveryAliases := r.remapTunnelledDiscovery(res)
	exposureFindings := 0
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

	// ── 资产价值分层 + 蜜罐标记（2026-12-18）───────────────────────────────
	sensitivePorts := map[int]bool{
		3306: true, 1433: true, 1521: true, 5432: true, 6379: true, 9200: true, 9300: true,
		27017: true, 2375: true, 2376: true, 2379: true, 6443: true, 10250: true, 7001: true,
		8848: true, 5601: true, 8161: true, 61616: true, 50070: true, 8088: true, 9000: true,
	}
	webByIP := map[string]int{}
	techByIP := map[string]bool{}
	for _, svc := range res.Services {
		if svc.IP == "" {
			continue
		}
		webByIP[svc.IP]++
		if len(svc.Technologies) > 0 {
			techByIP[svc.IP] = true
		}
	}
	for _, ip := range res.Resolved.IPs {
		ports := portsByIP[ip]
		if len(ports) == 0 && webByIP[ip] == 0 {
			continue
		}
		_, honeypot := res.Honeypots[ip]
		tier := "low"
		switch {
		case honeypot:
			tier = "honeypot"
		case techByIP[ip]:
			tier = "high"
		default:
			for _, ps := range ports {
				if sensitivePorts[ps.Port] {
					tier = "high"
					break
				}
			}
			if tier == "low" && webByIP[ip] > 0 {
				tier = "medium"
			}
		}
		if err := r.pg.Assets().MarkHostValue(ip, tier, honeypot, len(ports)); err != nil {
			r.logf("discover", "标记资产价值失败 %s: %v", ip, err)
			continue
		}
		if honeypot {
			detail := "端口维度 + 采样取证综合判定"
			if score, ok := res.HoneypotScores[ip]; ok {
				detail = fmt.Sprintf("评分 %.2f：%s", score.Value, honeydetect.Summary(score))
			}
			r.logf("guard", "蜜罐 %s：开放 %d 个端口，已标记并跳过服务登记与后续扫描（%s）", ip, len(ports), detail)
		}
	}

	linked := 0
	for _, ip := range res.Resolved.IPs {
		ports := portsByIP[ip]
		if len(ports) == 0 && !serviceIPs[ip] {
			continue
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
		id, err := r.pg.Assets().UpsertIP(db.UpsertIPReq{IP: ip, OpenPorts: ports})
		if err != nil {
			r.logf("discover", "写入 IP 资产失败 %s: %v", ip, err)
			continue
		}
		idx.byIP[ip] = id
		note := "端口探测"
		if len(ports) > 0 {
			parts := make([]string, 0, len(ports))
			for _, p := range ports {
				parts = append(parts, strconv.Itoa(p.Port))
			}
			note = "开放端口: " + strings.Join(parts, ",")
		}
		if err := r.pg.AddScanTaskAsset(r.task.ID, db.ScanTaskAsset{
			AssetID: id, AssetType: "ip", Host: ip, Note: note,
		}); err != nil {
			r.logf("discover", "关联 IP 资产失败 %s: %v", ip, err)
			continue
		}
		linked++
	}

	for _, svc := range res.Services {
		status := svc.StatusCode
		length := svc.ContentLength
		// 统一归并：Web 资产登记到 http(s)://IP:端口 根地址，不带子路径。
		// 域名 URL 解析到 IP:端口，归并到 IP:端口格式（两边规则统一）。
		assetURL := svc.URL
		if svc.IP != "" && svc.Port > 0 {
			scheme := "http"
			if svc.Scheme == "https" {
				scheme = "https"
			}
			assetURL = fmt.Sprintf("%s://%s:%d", scheme, scanner.StripHostPort(svc.IP), svc.Port)
		}
		id, err := r.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           assetURL,
			Technologies:  svc.Technologies,
			StatusCode:    &status,
			ContentLength: &length,
			PageTitle:     svc.Title,
			IP:            svc.IP,
		})
		if err != nil {
			r.logf("discover", "写入 Web 资产失败 %s: %v", assetURL, err)
			continue
		}
		idx.addService(assetURL, id)
		note := ""
		if svc.Server != "" {
			note = "Server: " + svc.Server
		}
		if err := r.pg.AddScanTaskAsset(r.task.ID, db.ScanTaskAsset{
			AssetID: id, AssetType: "service", Host: svc.Host, URL: assetURL, Note: note,
			StatusCode: &status, PageTitle: svc.Title, Technologies: svc.Technologies,
		}); err != nil {
			r.logf("discover", "关联 Web 资产失败 %s: %v", svc.URL, err)
			continue
		}
		linked++
	}

	// Non-HTTP services (SSH, databases, Redis, TLS endpoints...) become their
	// own service assets so asset mapping covers the whole attack surface, not
	// just web apps. Banner/TLS data is stored in extra for hosts, scripts and
	// reports to reuse.
	httpCovered := map[string]bool{}
	for _, svc := range res.Services {
		httpCovered[hostPortKey(svc.IP, svc.Port)] = true
	}
	for _, pf := range res.Ports {
		if httpCovered[hostPortKey(pf.IP, pf.Port)] {
			continue
		}
		if _, bad := res.Honeypots[pf.IP]; bad {
			continue // 蜜罐不登记服务资产，只保留 IP 资产 + 蜜罐标记
		}
		name := pf.Service
		if name == "" {
			name = "unknown"
		}
		extra := map[string]any{"source": "scan"}
		if pf.Banner != "" {
			extra["banner"] = pf.Banner
		}
		if pf.Product != "" {
			extra["product"] = pf.Product
		}
		if pf.TLS {
			extra["tls"] = true
			if pf.CertCN != "" {
				extra["cert_cn"] = pf.CertCN
			}
		}
		id, err := r.pg.Assets().UpsertOtherService(db.UpsertOtherServiceReq{
			IP: pf.IP, Port: pf.Port, ServiceName: name, Extra: extra, TaskID: r.task.ID,
		})
		if err != nil {
			r.logf("discover", "写入服务资产失败 %s:%d: %v", pf.IP, pf.Port, err)
			continue
		}
		idx.addOtherService(pf.IP, pf.Port, id)
		// banner 识别出的具体产品落成指纹观察：Service 只说明「是什么协议」，
		// 指纹驱动选模板要的是「是谁家的什么产品」。
		if pf.Product != "" {
			if err := r.pg.SaveAssetFingerprint(id, net.JoinHostPort(pf.IP, strconv.Itoa(pf.Port)),
				pf.Product, "", "service", []string{"banner"}, pf.Banner, "hit"); err != nil {
				r.logf("discover", "写入服务指纹失败 %s:%d: %v", pf.IP, pf.Port, err)
			}
		}
		note := fmt.Sprintf("%s 端口 %d", name, pf.Port)
		if pf.Product != "" {
			note = fmt.Sprintf("%s（%s）端口 %d", name, pf.Product, pf.Port)
		}
		if pf.Banner != "" {
			note += " · " + pf.Banner
			if len(note) > 160 {
				note = note[:160]
			}
		}
		if err := r.pg.AddScanTaskAsset(r.task.ID, db.ScanTaskAsset{
			AssetID: id, AssetType: "service", Host: pf.IP, Note: note,
		}); err != nil {
			r.logf("discover", "关联服务资产失败 %s:%d: %v", pf.IP, pf.Port, err)
			continue
		}
		linked++
		if r.recordExposedService(pf, name, id) {
			exposureFindings++
		}
	}
	for listener, internal := range discoveryAliases {
		if id, ok := idx.byURL[internal]; ok {
			if _, exists := idx.byURL[listener]; !exists {
				idx.byURL[listener] = id
			}
		}
		if id, ok := idx.byHostPort[internal]; ok {
			if _, exists := idx.byHostPort[listener]; !exists {
				idx.byHostPort[listener] = id
			}
		}
	}
	r.logf("discover", "资产入库完成：关联 %d 个资产，服务暴露发现 %d 条", linked, exposureFindings)
	return idx, linked, exposureFindings
}

// runAppDiscovery runs the app-layer phase (path-level systems under each web
// service) and registers every discovered system as its own asset so the same
// domain:port can hold multiple systems in the ledger.
func (r *scanRun) runAppDiscovery(res *scanner.DiscoverResult, assets *scanAssetIndex) ([]scanner.AppSystem, int) {
	services := res.Services
	if len(services) > maxAppServices {
		services = services[:maxAppServices]
		r.logf("app", "Web 服务 %d 个，仅对前 %d 个做应用层发现", len(res.Services), maxAppServices)
	}
	if len(services) == 0 {
		return nil, 0
	}
	r.setProgress("app", map[string]any{"services": len(services)})
	r.logf("app", "应用层发现：%d 个 Web 服务，探测同端口子路径系统", len(services))
	systems, err := scanner.AppDiscover(r.ctx, services, scanner.AppDiscoverOptions{
		MaxCandidates: 240,
		MaxJSFiles:    20,
		URLDeep:       r.task.Mode == "full",
		Concurrency:   8,
		Timeout:       8 * time.Second,
		Proxy:         r.task.Proxy,
		Logf:          func(format string, args ...any) { r.logf("app", format, args...) },
	})
	if err != nil {
		r.logf("app", "应用层发现失败：%v", err)
		return nil, 0
	}
	if r.ctx.Err() != nil {
		return nil, 0
	}
	r.setProgress("app", map[string]any{"systems": len(systems)})
	linked := 0
	for _, app := range systems {
		status := app.StatusCode
		length := app.ContentLength
		assetURL, assetIP := app.URL, app.IP
		if strings.TrimSpace(r.task.Proxy) != "" {
			host, port, ok := intranetTunnelIdentity(r.pg, app.IP, app.Port)
			if !ok {
				r.logf("app", "跳过本机应用层系统 %s：没有登记在册的隧道承载它", app.URL)
				continue
			}
			if host != app.IP {
				assetURL, assetIP = rewriteScanURL(app.URL, host, port), host
			}
		}
		id, err := r.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL:           assetURL,
			Technologies:  app.Technologies,
			StatusCode:    &status,
			ContentLength: &length,
			PageTitle:     app.Title,
			IP:            assetIP,
		})
		if err != nil {
			r.logf("app", "写入应用层系统资产失败 %s: %v", assetURL, err)
			continue
		}
		assets.addService(assetURL, id)
		if assetURL != app.URL {
			// 系统是在隧道监听地址上发现的：别名让后续发现仍能关联到这条按内网
			// 身份登记的资产。
			assets.addService(app.URL, id)
		}
		note := "应用层系统 · 来源 " + appSourceLabel(app.Source)
		if app.Server != "" {
			note += " · " + app.Server
		}
		if err := r.pg.AddScanTaskAsset(r.task.ID, db.ScanTaskAsset{
			AssetID: id, AssetType: "app", Host: app.Host, URL: assetURL, Note: note,
			StatusCode: &status, PageTitle: app.Title, Technologies: app.Technologies,
		}); err != nil {
			r.logf("app", "关联应用层系统资产失败 %s: %v", assetURL, err)
			continue
		}
		linked++
	}
	if len(systems) > 0 {
		r.logf("app", "应用层发现完成：子路径系统 %d 个（入库 %d 个）", len(systems), linked)
	}
	return systems, linked
}

// runDirEnum 在 Web 服务上做一轮有预算的目录枚举。只跑前 5 个服务：
// 这是入口发现，不是全站爆破；全量模式也不该被一个字典拖成几小时。
func (r *scanRun) runDirEnum(services []scanner.WebService) int {
	if r.task.Mode != "full" || len(services) == 0 {
		return 0
	}
	limit := len(services)
	if limit > 5 {
		limit = 5
	}
	r.setProgress("dir", map[string]any{"services": limit})
	total := 0
	for _, svc := range services[:limit] {
		if r.ctx.Err() != nil {
			break
		}
		entries, err := scanner.DirFuzz(r.ctx, svc.URL, scanner.DirFuzzOptions{
			Extensions:  []string{"php", "bak", "zip", "txt"},
			Concurrency: 10,
			RateLimit:   20,
			Budget:      90 * time.Second,
			MaxRequests: 800,
			Proxy:       r.task.Proxy,
			Logf:        func(format string, args ...any) { r.logf("dir", format, args...) },
		})
		if err != nil {
			r.logf("dir", "%s 目录枚举失败：%v", svc.URL, err)
			continue
		}
		for _, e := range entries {
			if _, err := r.pg.AddScanTaskResult(r.task.ID, 0, db.ScanTaskResult{
				TemplateID: "dir-enum:" + e.Source,
				Name:       "目录/文件：" + e.Path,
				Severity:   "info",
				Host:       svc.Host,
				MatchedAt:  e.URL,
				Type:       "dir",
				Extracted:  []string{fmt.Sprintf("%d / %d bytes", e.Status, e.Length)},
				Raw: map[string]any{
					"status": e.Status, "length": e.Length, "location": e.Location,
					"request": string(e.Request), "response": string(e.Response),
				},
			}); err != nil {
				r.logf("dir", "保存目录枚举结果失败 %s: %v", e.URL, err)
				continue
			}
			total++
		}
	}
	if total > 0 {
		r.logf("dir", "目录枚举完成：%d 条有效入口（写入扫描结果）", total)
	}
	return total
}

func appSourceLabel(source string) string {
	switch source {
	case "dictionary":
		return "路径字典"
	case "robots":
		return "robots.txt"
	case "sitemap":
		return "sitemap"
	case "js":
		return "前端路由"
	default:
		return source
	}
}

// exposedServiceProfiles maps non-HTTP service labels to deterministic findings
// so a scan reports reachable high-risk services even when no POC template
// applies. Keyed by scanner service labels from target.go.
var exposedServiceProfiles = map[string]struct {
	name     string
	severity string
	risk     string
}{
	"mysql":         {"MySQL 数据库服务对外暴露", "medium", "数据库端口可从扫描网络直接连接，弱口令或未授权访问会导致业务数据泄露"},
	"postgresql":    {"PostgreSQL 数据库服务对外暴露", "medium", "数据库端口可从扫描网络直接连接，需确认认证与访问控制"},
	"mssql":         {"Microsoft SQL Server 服务对外暴露", "medium", "数据库端口可从扫描网络直接连接，需确认认证与访问控制"},
	"oracle":        {"Oracle 数据库服务对外暴露", "medium", "数据库监听端口可从扫描网络直接连接，需确认认证与访问控制"},
	"redis":         {"Redis 服务对外暴露", "high", "Redis 未授权访问可读取或篡改数据，并可能借助模块扩展执行命令"},
	"mongodb":       {"MongoDB 服务对外暴露", "high", "MongoDB 未授权访问可直接读写业务数据"},
	"mongodb-alt":   {"MongoDB 服务对外暴露", "high", "MongoDB 未授权访问可直接读写业务数据"},
	"memcached":     {"Memcached 服务对外暴露", "high", "Memcached 无认证，暴露后可用于缓存投毒与数据泄露"},
	"elasticsearch": {"Elasticsearch 服务对外暴露", "high", "Elasticsearch 暴露后可能被未授权读写索引数据"},
	"docker":        {"Docker Remote API 对外暴露", "critical", "Docker API 暴露等同于宿主机控制权，攻击者可创建特权容器逃逸"},
	"telnet":        {"Telnet 明文管理服务对外暴露", "high", "Telnet 以明文传输凭据，可被嗅探并用于管理端登录"},
	"ftp":           {"FTP 服务对外暴露", "low", "FTP 以明文传输凭据，且常允许匿名访问，需确认业务必要性"},
	"smb":           {"SMB 文件共享服务对外暴露", "medium", "SMB 暴露会增加横向移动与漏洞利用面，需确认访问控制"},
	"rdp":           {"RDP 远程桌面服务对外暴露", "medium", "RDP 暴露会增加暴力破解与远程漏洞利用风险"},
	"vnc":           {"VNC 服务对外暴露", "high", "VNC 常缺少认证或使用弱口令，暴露后可直接接管桌面"},
	"vnc-alt":       {"VNC 服务对外暴露", "high", "VNC 常缺少认证或使用弱口令，暴露后可直接接管桌面"},
	"etcd":          {"etcd 服务对外暴露", "high", "etcd 暴露可能导致集群配置与密钥泄露"},
	"zookeeper":     {"ZooKeeper 服务对外暴露", "medium", "ZooKeeper 未授权访问可读取集群元数据"},
	"couchdb":       {"CouchDB 服务对外暴露", "medium", "CouchDB 暴露后可被未授权读取或写入数据库"},
	"kubernetes":    {"Kubernetes API 对外暴露", "high", "Kubernetes API 暴露后需确认认证与鉴权配置"},
}

// recordExposedService persists one exposure finding plus its scan-task result
// row. It returns true when a finding was created or merged.
func (r *scanRun) recordExposedService(pf scanner.PortFinding, service string, assetID int64) bool {
	profile, ok := exposedServiceProfiles[strings.ToLower(service)]
	if !ok {
		return false
	}
	hostPort := net.JoinHostPort(pf.IP, strconv.Itoa(pf.Port))
	templateID := "exposed-service-" + strings.ToLower(service)
	// 只有 TCP 可连、没有协议级证据的端口不生成发现：中间设备会对任意端口 accept，
	// 这类端口报成「服务对外暴露」就是误报。资产里仍保留该端口，只是不下结论。
	if !pf.Verified {
		r.logf("discover", "跳过服务暴露发现 %s（%s）：未取得协议级证据（%s）", hostPort, service, pf.VerifyDetail)
		return false
	}
	// Banner 是端口探测唯一真实抓到的协议字节，渲染成 hexdump 后即可逐字节复现，
	// 所以写入发现的原始报文列，而不是让报告落到「未采集到原始报文」。
	packet := scanner.ProtocolBannerPacket(service, hostPort, pf.BannerRaw)
	evidence := strings.Builder{}
	fmt.Fprintf(&evidence, "服务暴露: %s %d/tcp\n类型: %s\n主机: %s\n", service, pf.Port, service, hostPort)
	if pf.Banner != "" {
		banner := cleanHTTPText(pf.Banner, 2048)
		fmt.Fprintf(&evidence, "Banner: %s\n", banner)
	}
	if pf.TLS {
		fmt.Fprintf(&evidence, "TLS: 是")
		if pf.CertCN != "" {
			fmt.Fprintf(&evidence, "（证书 CN: %s）", pf.CertCN)
		}
		evidence.WriteString("\n")
	}
	fmt.Fprintf(&evidence, "探测方式: TCP 端口探测 + 服务 Banner 指纹识别\n风险说明: %s\n", profile.risk)

	var findingID int64
	if r.task.CreateFindings {
		if minRank := severityRank(r.task.MinSeverity); minRank <= 0 || severityRank(profile.severity) >= minRank {
			summary := fmt.Sprintf("%s（%s），端口探测确认该服务可从扫描网络直接访问（自动化漏扫 #%d）", profile.name, hostPort, r.task.ID)
			id, created, err := r.pg.UpsertFinding(0, 0, templateID, profile.name, profile.severity, summary, evidence.String(),
				fmt.Sprintf("scan:%d", r.task.ID), []int64{assetID},
				fmt.Sprintf("exposure:%s:%s", templateID, hostPort))
			if err != nil {
				r.logf("discover", "写入服务暴露发现失败 %s: %v", hostPort, err)
			} else {
				findingID = id
				autoReport := report.BuildFindingReport(report.FindingReportInput{
					FindingID:       id,
					Name:            profile.name,
					VulnClass:       templateID,
					Severity:        profile.severity,
					Status:          db.FindingPending,
					Summary:         summary,
					Evidence:        evidence.String(),
					TaskDescription: fmt.Sprintf("#%d %s", r.task.ID, r.task.Name),
					Source:          fmt.Sprintf("自动化漏扫任务 #%d（端口探测与服务指纹）", r.task.ID),
					TemplateID:      templateID,
					Host:            hostPort,
					MatchedAt:       hostPort,
					Type:            strings.ToLower(service),
					HTTPResponse:    packet,
					GeneratedAt:     time.Now(),
				})
				if err := r.pg.SetFindingHTTPArtifactsAndAutoReport(id, "", packet, autoReport); err != nil {
					r.logf("discover", "保存服务暴露报告失败 %s: %v", hostPort, err)
				}
				if created {
					r.logf("discover", "新增服务暴露发现 #%d：%s（%s）", id, profile.name, hostPort)
				}
			}
		}
	}
	extracted := []string{}
	if pf.Banner != "" {
		extracted = append(extracted, cleanHTTPText(pf.Banner, 512))
	}
	if _, err := r.pg.AddScanTaskResult(r.task.ID, findingID, db.ScanTaskResult{
		TemplateID: templateID,
		Name:       profile.name,
		Severity:   profile.severity,
		Host:       pf.IP,
		MatchedAt:  hostPort,
		Type:       "service-exposure",
		Extracted:  extracted,
		Raw:        map[string]any{"service": service, "port": pf.Port, "banner": pf.Banner},
	}); err != nil {
		r.logf("discover", "保存服务暴露结果失败 %s: %v", hostPort, err)
	}
	return findingID > 0
}

// versionMatchesAny 判断任一观察到的产品版本是否落在 [lo,hi] 区间内。
// 版本用点分数字比较（1.2.10 > 1.2.9），带非数字后缀时截到数字部分。
func versionMatchesAny(versions map[string]string, rng [2]string) bool {
	for _, v := range versions {
		cmpLo := compareVersion(v, rng[0])
		cmpHi := compareVersion(v, rng[1])
		if rng[0] != "" && cmpLo < 0 {
			continue
		}
		if rng[1] != "" && cmpHi > 0 {
			continue
		}
		return true
	}
	return false
}

func compareVersion(a, b string) int {
	if strings.TrimSpace(b) == "" {
		return 0
	}
	parse := func(s string) []int {
		s = strings.TrimSpace(s)
		if i := strings.IndexAny(s, "-+"); i >= 0 {
			s = s[:i]
		}
		parts := strings.Split(s, ".")
		out := make([]int, 0, len(parts))
		for _, p := range parts {
			n := 0
			for _, ch := range p {
				if ch < '0' || ch > '9' {
					break
				}
				n = n*10 + int(ch-'0')
			}
			out = append(out, n)
		}
		return out
	}
	x, y := parse(a), parse(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var xi, yi int
		if i < len(x) {
			xi = x[i]
		}
		if i < len(y) {
			yi = y[i]
		}
		if xi < yi {
			return -1
		}
		if xi > yi {
			return 1
		}
	}
	return 0
}

func (r *scanRun) selectTemplates(services []scanner.WebService) ([]scanner.NucleiTemplate, []int64, error) {
	task := r.task
	minRank := severityRank(task.MinSeverity)
	if task.MinSeverity != "" && minRank < 0 {
		return nil, nil, fmt.Errorf("无效的最低危险等级: %s", task.MinSeverity)
	}
	var pocs []db.POCTemplate
	var err error
	switch task.Mode {
	case "auto":
		if !task.Fingerprint {
			r.logf("match", "自动匹配已关闭（fingerprint=false），不加载 POC")
			return nil, nil, nil
		}
		techSet := map[string]bool{}
		for _, svc := range services {
			for _, tech := range svc.Technologies {
				techSet[tech] = true
			}
		}
		techs := make([]string, 0, len(techSet))
		for tech := range techSet {
			techs = append(techs, tech)
		}
		// S1：用指纹规则库（finger.yaml）再识别一次：body/header/title + favicon 双哈希。
		// 结果落到 asset_fingerprints，并把产品名并进 techs 参与 POC 匹配。
		fpTechs, versions := r.collectFingerprints(services)
		for _, t := range fpTechs {
			if !techSet[t] {
				techSet[t] = true
			}
		}
		techs = make([]string, 0, len(techSet))
		for t := range techSet {
			techs = append(techs, t)
		}
		sort.Strings(techs)
		r.logf("match", "识别技术指纹 %d 个（含规则库）：%s", len(techs), strings.Join(techs, ", "))

		// S2：按指纹版本过滤 POC（模板可在 version_min/version_max 里声明区间）。
		var versionRanges map[int64][2]string
		if len(versions) > 0 {
			versionRanges, err = r.fingerprintVersionRanges()
			if err != nil {
				return nil, nil, fmt.Errorf("加载 POC 版本区间失败: %w", err)
			}
		}
		_ = versionRanges
		// 无指纹不直接放弃：MatchTemplates 会回退到通用 dast 模板（反射型 SSTI/XSS 等），
		// 让这类无需特定指纹的探测仍能对目标执行。
		// 这里必须赋给函数级 err：用 := 会派生一个只在 case 块内可见的 err，
		// 下面 pocs 的加载错误就落到那个影子变量上，switch 之后的 err 检查永远是 nil，
		// auto 模式下 POC 加载失败会静默变成「0 命中」。
		var metas []db.POCTemplate
		metas, err = r.pg.ListEnabledPOCMetadata()
		if err != nil {
			return nil, nil, fmt.Errorf("加载 POC 元数据失败: %w", err)
		}
		rankByID := make(map[int64]int, len(metas))
		smeta := make([]scanner.TemplateMeta, 0, len(metas))
		for _, p := range metas {
			if p.Protocol == "workflow" {
				continue
			}
			rank := severityRank(p.Severity)
			if minRank > 0 && rank < minRank {
				continue
			}
			rankByID[p.ID] = rank
			smeta = append(smeta, scanner.TemplateMeta{ID: p.ID, TemplateID: p.TemplateID, Name: p.Name, Tags: p.Tags, Fingerprint: p.Fingerprint})
		}
		ids := scanner.MatchTemplates(techs, smeta)
		if len(versionRanges) > 0 {
			kept := ids[:0]
			for _, id := range ids {
				rng := versionRanges[id]
				if rng[0] == "" && rng[1] == "" {
					kept = append(kept, id)
					continue
				}
				if versionMatchesAny(versions, rng) {
					kept = append(kept, id)
				}
			}
			if len(kept) != len(ids) {
				r.logf("match", "版本区间过滤：%d → %d 个 POC", len(ids), len(kept))
			}
			ids = kept
		}
		prioritizeAutoTemplates(ids, rankByID)
		matched := len(ids)
		if matched > maxAutoTemplates {
			ids = ids[:maxAutoTemplates]
		}
		if matched == 0 {
			r.logf("match", "指纹未命中任何 POC")
			return nil, nil, nil
		}
		r.logf("match", "指纹命中 %d 个 POC，按危险等级优先选取 %d 个（最低等级：%s）",
			matched, len(ids), severityLabel(task.MinSeverity))
		pocs, err = r.pg.POCTemplatesByIDs(ids)
	case "selected":
		pocs, err = r.pg.POCTemplatesByIDs(task.POCIDs)
	case "recon":
		// asset-only 不会走到这里（execute 已提前返回）；防御性占位，避免未知模式。
		return nil, nil, nil
	case "full":
		var enabledTotal int
		pocs, enabledTotal, err = r.pg.ListEnabledPOCContents(maxFullTemplates)
		if err == nil && enabledTotal > len(pocs) {
			r.logf("match", "启用 POC 共 %d 个，超出全量上限 %d：按危险等级优先加载，最低等级的 %d 个本轮不执行",
				enabledTotal, len(pocs), enabledTotal-len(pocs))
		}
		r.logf("match", "全量模式加载 %d 个启用的 POC（按危险等级优先）", len(pocs))
	default:
		return nil, nil, fmt.Errorf("未知扫描模式: %s", task.Mode)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("加载 POC 失败: %w", err)
	}
	out := make([]scanner.NucleiTemplate, 0, len(pocs))
	ids := make([]int64, 0, len(pocs))
	seen := map[string]bool{}
	for _, p := range pocs {
		if p.Protocol == "workflow" || strings.TrimSpace(p.Content) == "" {
			continue
		}
		if minRank > 0 && severityRank(p.Severity) < minRank {
			continue
		}
		if seen[p.TemplateID] {
			continue
		}
		seen[p.TemplateID] = true
		out = append(out, scanner.NucleiTemplate{ID: p.TemplateID, Content: p.Content})
		ids = append(ids, p.ID)
	}
	r.logf("match", "准备执行 %d 个 POC（最低等级：%s）", len(out), severityLabel(task.MinSeverity))
	return out, ids, nil
}

// prioritizeAutoTemplates sorts matched IDs by severity (critical first) so the
// auto-mode cap keeps high-value templates instead of an arbitrary ID slice.
func prioritizeAutoTemplates(ids []int64, rankByID map[int64]int) {
	sort.SliceStable(ids, func(i, j int) bool {
		ri, rj := rankByID[ids[i]], rankByID[ids[j]]
		if ri != rj {
			return ri > rj
		}
		return ids[i] < ids[j]
	})
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "", "all":
		return 0
	case "info":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return -1
	}
}

func severityLabel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "":
		return "不限"
	case "info":
		return "info"
	case "low":
		return "low"
	case "medium":
		return "medium"
	case "high":
		return "high"
	case "critical":
		return "critical"
	}
	return sev
}

func (r *scanRun) nucleiTargets(res *scanner.DiscoverResult, raw []scanner.Target, apps []scanner.AppSystem) []string {
	seen := map[string]bool{}
	out := []string{}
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
	hasServices := len(out) > 0
	if hasServices {
		for _, pf := range res.Ports {
			if scanner.IsWebPort(pf.Port) {
				continue
			}
			add(net.JoinHostPort(pf.IP, strconv.Itoa(pf.Port)))
		}
	} else {
		for _, t := range raw {
			if t.Kind == scanner.KindURL {
				add(t.URL)
			} else if t.Kind != scanner.KindCIDR {
				add(t.Host)
			}
		}
		for _, pf := range res.Ports {
			add(net.JoinHostPort(pf.IP, strconv.Itoa(pf.Port)))
		}
	}
	for ip, domains := range res.Resolved.DomainsByIP {
		for _, domain := range domains {
			for _, pf := range res.Ports {
				if pf.IP != ip || scanner.IsWebPort(pf.Port) {
					continue
				}
				add(net.JoinHostPort(domain, strconv.Itoa(pf.Port)))
			}
		}
	}
	// 应用层系统作为额外 nuclei 目标：每条模板会对每个目标执行，全量模式
	// 下路径目标过多会把模板×目标乘积拉爆，故只带最有信号的一小部分
	// （后台类来源优先、带指纹的优先）。
	if len(apps) > maxAppNucleiTargets {
		sort.SliceStable(apps, func(i, j int) bool {
			si, sj := appSourceRank(apps[i].Source), appSourceRank(apps[j].Source)
			if si != sj {
				return si < sj
			}
			return len(apps[i].Technologies) > len(apps[j].Technologies)
		})
		dropped := len(apps) - maxAppNucleiTargets
		apps = apps[:maxAppNucleiTargets]
		r.logf("scan", "应用层系统 %d 个，仅前 %d 个进入 POC 执行（后台类/带指纹优先），其余仅登记资产", dropped+maxAppNucleiTargets, maxAppNucleiTargets)
	}
	for _, app := range apps {
		add(app.URL)
	}
	if len(out) > maxScanNucleiTargets {
		r.logf("scan", "扫描目标 %d 个，超过上限 %d，已截断", len(out), maxScanNucleiTargets)
		out = out[:maxScanNucleiTargets]
	}
	return out
}

// scanSalvageTimeout bounds how long a canceled or timed-out run may keep writing
// to the database after its own context is gone. nuclei 亲眼产出的命中是证据：进程要
// 停止不该让它们消失，但也不能无限期挂住关闭流程。
const scanSalvageTimeout = 30 * time.Second

// salvageResults 决定用哪个上下文落库一片命中：任务上下文还在就用它（取消时及早收手），
// 已经中断就换一个不带取消、最多 scanSalvageTimeout 的新上下文，把已产出的命中救回来。
func (r *scanRun) salvageResults(results []scanner.NucleiResult, assets *scanAssetIndex) (int, int, map[string]int64, error) {
	if r.ctx.Err() == nil {
		return r.persistResultsCtx(r.ctx, results, assets)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), scanSalvageTimeout)
	defer cancel()
	stored, findings, ids, err := r.persistResultsCtx(ctx, results, assets)
	if ctx.Err() != nil && !errors.Is(ctx.Err(), context.Canceled) {
		r.logf("scan", "抢救已产出的命中时超时（%s），其余结果已保留", scanSalvageTimeout)
	}
	return stored, findings, ids, err
}

// persistResultsCtx 落库 nuclei 命中。返回第一个写库错误：结果或发现没进库的分片不能
// 被记成完成，否则续扫会跳过一片其实什么都没留下的进度。
func (r *scanRun) persistResultsCtx(ctx context.Context, results []scanner.NucleiResult, assets *scanAssetIndex) (int, int, map[string]int64, error) {
	stored, findingCount, createdCount, merged := 0, 0, 0, 0
	findingIDs := map[string]int64{}
	seen := map[string]bool{}
	var persistErr error
	// 批量查 POC 模板自带的 description，用于报告的影响与危害段落（比关键词匹配更精确）。
	pocDescMap := map[string]string{}
	{
		tidSet := map[string]bool{}
		for _, res := range results {
			tid := strings.TrimSpace(res.TemplateID)
			if tid != "" {
				tidSet[tid] = true
			}
		}
		if len(tidSet) > 0 {
			tids := make([]string, 0, len(tidSet))
			for tid := range tidSet {
				tids = append(tids, tid)
			}
			if tpls, err := r.pg.POCTemplatesByTemplateIDs(tids); err == nil {
				for _, t := range tpls {
					pocDescMap[t.TemplateID] = t.Description
				}
			}
		}
	}
	// B3：nuclei 的 -jsonl 里带真实收发，先按任务窗口落一份——候选反查与证据
	// 提升才能看见「代理没记到的那些请求」。
	r.s.importToolTraffic(r.task.ID, results)
	for i, res := range results {
		if ctx.Err() != nil {
			break
		}
		key := scanResultKey(res)
		if seen[key] {
			continue
		}
		seen[key] = true
		sev := strings.ToLower(strings.TrimSpace(res.Severity))
		rawPacket := report.IsRawProtocolType(res.Type)
		httpReq := cleanPacketText(res.Request, maxStoredHTTPRequest, rawPacket)
		httpResp := cleanPacketText(res.Response, maxStoredHTTPResponse, rawPacket)
		var findingID int64
		// POC 漏扫命中（nuclei 模板确认的漏洞）一律落地 findings 证据，不再受
		// CreateFindings 开关限制：命中即是有 severity 的确认漏洞，证据（HTTP 报文、
		// 复现序列、报告）落地后能直接转给 LLM 核验（retester）。CreateFindings 只
		// 继续控制「服务暴露/弱口令基线」这类旁路发现（见 scan_baseline.go / 1918 行）。
		if db.ValidSeverity(sev) {
			evidence := formatScanEvidence(res)
			summary := fmt.Sprintf("%s 在 %s 命中（自动化漏扫 #%d）", displayOr(res.Name, res.TemplateID), displayOr(res.MatchedAt, res.Host), r.task.ID)
			dedupeKey := findingDedupeKey(res.TemplateID, displayOr(res.MatchedAt, res.Host))
			id, created, err := r.pg.UpsertFinding(0, 0, res.TemplateID, res.Name, sev, summary, evidence,
				fmt.Sprintf("scan:%d", r.task.ID), assets.idsFor(res.MatchedAt, res.Host), dedupeKey)
			if err != nil {
				r.logf("finalize", "写入发现失败 %s: %v", res.TemplateID, err)
				if persistErr == nil {
					persistErr = fmt.Errorf("写入发现失败 %s: %w", res.TemplateID, err)
				}
			} else {
				findingID = id
				findingIDs[key] = id
				findingCount++
				if created {
					createdCount++
				} else {
					merged++
				}
				autoReport := report.BuildFindingReport(report.FindingReportInput{
					FindingID:       id,
					Name:            res.Name,
					VulnClass:       res.TemplateID,
					Severity:        sev,
					Status:          db.FindingPending,
					Summary:         summary,
					Evidence:        evidence,
					TaskDescription: fmt.Sprintf("#%d %s", r.task.ID, r.task.Name),
					Source:          fmt.Sprintf("自动化漏扫任务 #%d（nuclei 模板 %s）", r.task.ID, res.TemplateID),
					TemplateID:      res.TemplateID,
					Host:            res.Host,
					MatchedAt:       res.MatchedAt,
					Type:            res.Type,
					Curl:            res.Curl,
					Extracted:       res.Extracted,
					HTTPRequest:     httpReq,
					HTTPResponse:    httpResp,
					POCDescription:  pocDescMap[res.TemplateID],
					GeneratedAt:     time.Now(),
				})
				if err := r.pg.SetFindingHTTPArtifactsAndAutoReport(id, httpReq, httpResp, autoReport); err != nil {
					r.logf("finalize", "保存原始 HTTP/报告失败 %s: %v", res.TemplateID, err)
					if persistErr == nil {
						persistErr = fmt.Errorf("保存 %s 的原始报文/报告失败: %w", res.TemplateID, err)
					}
				}
				if err := r.attachReproductionSequence(ctx, res, id); err != nil && persistErr == nil {
					persistErr = fmt.Errorf("保存 %s 的复现报文序列失败: %w", res.TemplateID, err)
				}
			}
		}
		raw := sanitizeNucleiRaw(res.Raw)
		id, err := r.pg.AddScanTaskResult(r.task.ID, findingID, db.ScanTaskResult{
			TemplateID: res.TemplateID,
			Name:       res.Name,
			Severity:   sev,
			Host:       res.Host,
			MatchedAt:  res.MatchedAt,
			Type:       res.Type,
			Curl:       res.Curl,
			Extracted:  res.Extracted,
			Raw:        raw,
		})
		if err != nil {
			r.logf("finalize", "保存扫描结果失败 %s: %v", res.TemplateID, err)
			if persistErr == nil {
				persistErr = fmt.Errorf("保存扫描结果失败 %s: %w", res.TemplateID, err)
			}
			continue
		}
		if id > 0 {
			stored++
		}
		if (i+1)%20 == 0 {
			r.setProgress("finalize", map[string]any{"results": stored, "findings": findingCount})
		}
	}
	if merged > 0 {
		r.logf("finalize", "%d 条命中合并到既有发现（按模板+主机+路径去重），新增 %d 条", merged, createdCount)
	}
	return stored, findingCount, findingIDs, persistErr
}

// attachReproductionSequence stores every request/response nuclei recorded for
// a hit as finding evidence. Reports can then show the exploit request in
// addition to the matched proof request instead of only the final check.
func (r *scanRun) attachReproductionSequence(ctx context.Context, res scanner.NucleiResult, findingID int64) error {
	if findingID <= 0 || len(res.Exchanges) == 0 {
		return nil
	}
	raws := make([]evidence.RawExchange, 0, len(res.Exchanges))
	for _, ex := range res.Exchanges {
		req := cleanHTTPText(ex.Request, maxStoredHTTPRequest)
		resp := cleanHTTPText(ex.Response, maxStoredHTTPResponse)
		if strings.TrimSpace(req) == "" {
			continue
		}
		role, note := "supporting", "nuclei 模板复现序列中的报文"
		if ex.Request == res.Request && ex.Response == res.Response {
			role, note = "proof", "nuclei 命中的验证报文"
		}
		raws = append(raws, evidence.RawExchange{Request: req, Response: resp, Role: role, Note: note})
	}
	if err := r.s.evidenceStore().SaveRawExchanges(ctx, findingID, raws); err != nil {
		r.logf("finalize", "保存复现报文序列失败 %s: %v", res.TemplateID, err)
		return err
	}
	return nil
}

// scanResultKey identifies one hit within a scan run. It matches the key used
// for the finding-ID index handed to automatic exploitation.
func scanResultKey(res scanner.NucleiResult) string {
	key := res.TemplateID + "|" + res.MatchedAt
	if res.MatchedAt == "" {
		key = res.TemplateID + "|" + res.Host
	}
	return key
}

func formatScanEvidence(res scanner.NucleiResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "匹配地址: %s\n", displayOr(res.MatchedAt, res.Host))
	if res.Host != "" && res.Host != res.MatchedAt {
		fmt.Fprintf(&b, "主机: %s\n", res.Host)
	}
	fmt.Fprintf(&b, "模板: %s (%s)\n等级: %s\n", displayOr(res.Name, res.TemplateID), res.TemplateID, displayOr(res.Severity, "unknown"))
	if res.Type != "" {
		fmt.Fprintf(&b, "类型: %s\n", res.Type)
	}
	if len(res.Extracted) > 0 {
		fmt.Fprintf(&b, "提取结果: %s\n", strings.Join(res.Extracted, ", "))
	}
	if cred := scanCredentialHint(res.Raw); cred != "" {
		fmt.Fprintf(&b, "验证通过的口令: %s\n", cred)
	}
	if res.Request != "" || res.Response != "" {
		proto, suffix := "HTTP", "报文"
		if report.IsRawProtocolType(res.Type) {
			proto, suffix = strings.ToUpper(strings.TrimSpace(res.Type)), "数据"
		}
		b.WriteString("\n")
		if line := firstPacketLine(res.Request); line != "" {
			fmt.Fprintf(&b, "请求%s: %s\n", suffix, line)
		}
		if line := firstPacketLine(res.Response); line != "" {
			fmt.Fprintf(&b, "响应%s: %s\n", suffix, line)
		}
		fmt.Fprintf(&b, "原始 %s 请求/响应%s已保存，见漏洞详情的「证据 / PoC」与详细报告。\n", proto, suffix)
	}
	return b.String()
}

// firstPacketLine returns the request or status line of a raw HTTP packet so the
// evidence text carries the actual wire facts without embedding a curl command.
func firstPacketLine(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

// scanCredentialHint surfaces the pair a default-login template proved, so the
// finding states what actually worked instead of only naming the template.
func scanCredentialHint(raw map[string]any) string {
	meta, ok := raw["meta"].(map[string]any)
	if !ok {
		return ""
	}
	user, _ := meta["username"].(string)
	pass, _ := meta["password"].(string)
	if strings.TrimSpace(user) == "" || pass == "" {
		return ""
	}
	return user + " / " + pass
}

func cleanHTTPText(s string, limit int) string {
	return cleanPacketText(s, limit, false)
}

// cleanPacketText makes a captured packet storable and applies the storage cap.
// Raw protocol packets skip trimming because their trailing CRLF is part of the
// wire payload a human must resend.
func cleanPacketText(s string, limit int, raw bool) string {
	s = scanner.PacketText(s)
	if !raw {
		s = strings.TrimSpace(s)
	}
	if limit > 0 && len(s) > limit {
		s = scanner.PacketText(s[:limit])
		s += "\n\n[报文过长，已截断]"
	}
	return s
}

func sanitizeNucleiRaw(raw map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range raw {
		switch k {
		case "request", "response", "template", "template-encoded":
			continue
		}
		out[k] = v
	}
	return out
}

func displayOr(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

// redactProxyURL hides credentials embedded in a proxy URL before it reaches a
// log line or a UI hint; the address itself stays readable.
func redactProxyURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	return u.String()
}

// ---------- HTTP API ----------

func (s *Server) listScanTasks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	tasks, total, err := pg.ListScanTasksFiltered(
		atoiDefault(q.Get("limit"), 50), atoiDefault(q.Get("offset"), 0),
		q.Get("status"), q.Get("q"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, t := range tasks {
		t.Log = ""
	}
	writeJSON(w, 200, map[string]any{"scans": tasks, "total": total})
}

// guardScanTargets 是 POC 漏扫的授权闸：只拦平台资产禁令（block 规则），
// 客户授权清单与任务范围都不作为前置——漏扫任务的目标清单就是本次授权范围。
func (s *Server) guardScanTargets(targets []scanner.Target) (deny, warn string) {
	urls, hosts, err := guardProbeTargets(targets)
	if err != nil {
		return err.Error(), ""
	}
	if s.m == nil || s.m.pg == nil || len(urls)+len(hosts) == 0 {
		return "", ""
	}
	domains, ips := splitTargetHosts(hosts)
	blocks, err := s.m.pg.ListAssetInterceptRules()
	if err != nil {
		// 规则读不到时放行：漏扫是用户明确指定的目标清单，因内部故障全拒
		// 会把批量任务整体堵死；资产禁令是运营配置的红线，通常为空。
		log.Printf("[scan][guard] 读取资产拦截规则失败(放行): %v", err)
		return "", ""
	}
	if len(blocks) == 0 {
		return "", ""
	}
	if rule, matched, ok := db.MatchAssetInterceptRules(blocks, domains, ips, urls); ok {
		return fmt.Sprintf("目标 %s %s，该资产被平台禁止测试", matched, rule.Reason()), ""
	}
	return "", ""
}

func (s *Server) createScanTask(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req db.ScanTaskInput
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	// 队列分类由入口决定，不接受请求体覆盖：否则任何调用方都能把任务塞进
	// 并发更宽的队列（或挤掉别人的名额）。纯 POC 漏扫走 POST /api/pocs/scan。
	req.QueueClass = "scan"
	targets, err := scanner.ParseTargets(cleanTargets(req.Targets))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 两阶段流水线（2026-12-08）：目标数不设上限，每个目标拆成独立任务排队，
	// 并发由 scan_concurrency_limit 控制。这里只展开 CIDR 用于端口预算估算，不再拒绝。
	ipEstimate := 0
	for _, t := range targets {
		if t.Kind == scanner.KindCIDR {
			ips, err := cidrIPs(t.Host)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			ipEstimate += len(ips)
		} else {
			ipEstimate++
		}
	}
	// 授权口径：POC 漏扫任务本身即授权——调用方此刻指定的目标就是本次范围，
	// 客户授权清单不再作为前置（批量漏扫上百个外网目标时逐条补授权不现实）。
	// 平台资产禁令（block 规则）仍然生效，被禁资产照拦。
	if deny, _ := s.guardScanTargets(targets); deny != "" {
		writeErr(w, 400, "目标被平台拒绝，未创建任务："+deny)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "auto", "selected", "full", "recon":
	default:
		writeErr(w, 400, "扫描模式必须是 auto、selected、full 或 recon")
		return
	}
	req.Ports = strings.TrimSpace(req.Ports)
	if req.Ports == "" {
		req.Ports = "top1000"
	}
	ports, err := scanner.ParsePortSpec(req.Ports)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 端口预算不再拒绝：超限时由 Discover 内部的 MaxPortChecks 收敛，
	// 并把「探测量偏大」写进任务日志，让操作员看到而不是直接吃闭门羹。
	portChecks := ipEstimate * len(ports)
	if portChecks > maxScanPortChecks {
		log.Printf("[scan] 端口预算提示：约 %d 次探测超过常规上限 %d，由发现阶段内部收敛",
			portChecks, maxScanPortChecks)
	}
	_ = portChecks
	req.MinSeverity = strings.ToLower(strings.TrimSpace(req.MinSeverity))
	// 交付口径（2026-12-07）：漏扫默认不收低危——未指定等级时按 medium 起，
	// 只跑 medium/high/critical。要全量（含 low/info）必须显式传 info。
	if req.MinSeverity == "" || req.MinSeverity == "none" {
		req.MinSeverity = "medium"
	}
	if req.MinSeverity != "" && severityRank(req.MinSeverity) < 2 {
		writeErr(w, 400, "最低危险等级必须是 low、medium、high 或 critical")
		return
	}
	if mode == "auto" {
		req.Fingerprint = true
	}
	if mode == "selected" {
		ids := uniqueIDs(req.POCIDs)
		if len(ids) == 0 {
			writeErr(w, 400, "专项扫描请至少选择一个 POC")
			return
		}
		if len(ids) > maxScanPOCs {
			writeErr(w, 400, fmt.Sprintf("单次最多选择 %d 个 POC", maxScanPOCs))
			return
		}
		req.POCIDs = ids
	} else {
		req.POCIDs = nil
	}
	if req.RateLimit <= 0 {
		req.RateLimit = 50
	}
	if req.RateLimit > 1000 {
		req.RateLimit = 1000
	}
	if req.Concurrency <= 0 {
		req.Concurrency = 25
	}
	if req.Concurrency > 100 {
		req.Concurrency = 100
	}
	if req.TimeoutSeconds <= 0 {
		req.TimeoutSeconds = 0 // 0 = 不限时，用户只要单次请求 5s 超时
	}
	req.Proxy = strings.TrimSpace(req.Proxy)
	if req.Proxy != "" {
		normalized, err := scanner.NormalizeProxyURL(req.Proxy)
		if err != nil {
			writeErr(w, 400, "代理地址无效："+err.Error())
			return
		}
		req.Proxy = normalized
	}
	if err := normalizeScanWebshell(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Mode = mode
	req.Targets = make([]string, 0, len(targets))
	for _, t := range targets {
		req.Targets = append(req.Targets, t.Raw)
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = "自动化漏扫 " + time.Now().Format("01-02 15:04") + " " + targets[0].Raw
	}

	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		writeErr(w, 500, "加载资产拦截规则失败: "+err.Error())
		return
	}
	if reason, blocked := scanTargetBlockReason(rules, targets); blocked {
		writeErr(w, 400, "目标命中资产拦截规则，已拒绝创建："+reason)
		return
	}
	if mode == "selected" {
		pocs, err := pg.POCTemplatesByIDs(req.POCIDs)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		runnable := 0
		for _, p := range pocs {
			if p.Protocol != "workflow" {
				runnable++
			}
		}
		if runnable == 0 {
			writeErr(w, 400, "所选 POC 不存在、已禁用或均为 workflow")
			return
		}
	}
	// 两阶段流水线：每个目标建一对任务（指纹 discover + POC 阻塞等待）。
	// 指纹任务跑完自动激活对应 POC 任务，两级各自排队、独立占并发名额。
	// phase=poc_direct 时跳过指纹：每个目标只建一个 POC 任务（目标已是精确 URL，
	// 直接用轻量探测选模板并跑 nuclei），适配「只做 POC 漏扫」的批量 URL 场景。
	if len(req.Targets) == 0 {
		writeErr(w, 400, "没有可扫描的目标")
		return
	}
	// 父任务：代表这一整批 URL 的专项扫描，只建一条、进任务列表；引擎派生的
	// discover/POC 子任务通过 parent_id 挂到它下面作为执行明细（列表隐藏）。
	// 父任务 is_group=true，不进扫描队列，进度由子任务实时聚合而来。
	groupReq := req
	groupReq.Targets = req.Targets
	groupReq.Phase = ""
	groupReq.DependsOn = 0
	groupReq.ParentID = 0
	groupReq.IsGroup = true
	group, err := pg.CreateScanTask(groupReq)
	if err != nil {
		writeErr(w, 500, "创建扫描父任务失败: "+err.Error())
		return
	}
	parentID := group.ID

	// P2 2026-12-17：资产测绘旁路（mode=recon）——每个目标只建一个独立的
	// 测绘任务（phase=discover），不派生 POC 子任务。discover 的 execute() 在
	// 资产入库后提前返回（recon_only），因此不会目录枚举/弱口令/POC/深挖。
	if req.Mode == "recon" {
		for i, target := range req.Targets {
			one := req
			one.Targets = []string{target}
			one.Phase = "discover"
			one.DependsOn = 0
			one.ParentID = parentID
			one.Name = fmt.Sprintf("%s [%d/%d] %s", req.Name, i+1, len(req.Targets), target)
			if _, err := pg.CreateScanTask(one); err != nil {
				writeErr(w, 500, fmt.Sprintf("创建测绘任务失败（第 %d 个）: %s", i+1, err.Error()))
				return
			}
		}
		if s.scanMgr != nil {
			s.scanMgr.wakeup()
		}
		if group.Summary == nil {
			group.Summary = map[string]any{}
		}
		group.Summary["note"] = fmt.Sprintf("已建 1 个父任务，派生 %d 个资产测绘子任务（仅测绘、不跑 POC）", len(req.Targets))
		writeJSON(w, 201, group)
		return
	}
	if req.Phase == "poc_direct" {
		for i, target := range req.Targets {
			one := req
			one.Targets = []string{target}
			one.Phase = "poc"
			one.ParentID = parentID
			one.Name = fmt.Sprintf("%s [%d/%d] %s", req.Name, i+1, len(req.Targets), target)
			_, err := pg.CreateScanTaskDirectPOC(one)
			if err != nil {
				writeErr(w, 500, fmt.Sprintf("创建 POC 任务失败（第 %d 个）: %s", i+1, err.Error()))
				return
			}
		}
		if s.scanMgr != nil {
			s.scanMgr.wakeup()
		}
		if group.Summary == nil {
			group.Summary = map[string]any{}
		}
		group.Summary["note"] = fmt.Sprintf("已建 1 个父任务，派生 %d 个纯 POC 子任务，按并发上限排队", len(req.Targets))
		writeJSON(w, 201, group)
		return
	}
	for i, target := range req.Targets {
		one := req
		one.Targets = []string{target}
		one.Phase = "discover"
		one.DependsOn = 0
		one.ParentID = parentID
		one.Name = fmt.Sprintf("%s [%d/%d] %s", req.Name, i+1, len(req.Targets), target)
		discover, err := pg.CreateScanTask(one)
		if err != nil {
			writeErr(w, 500, "创建指纹任务失败: "+err.Error())
			return
		}
		pocReq := one
		pocReq.Phase = "poc"
		pocReq.DependsOn = discover.ID
		pocReq.Name = discover.Name + " · POC"
		// POC 任务初始 blocked，等待指纹完成后由 ActivatePocTasks 激活。
		pocTask, err := pg.CreateScanTaskBlocked(pocReq)
		if err != nil {
			writeErr(w, 500, "创建 POC 任务失败: "+err.Error())
			return
		}
		_ = pg.LinkPocTask(discover.ID, pocTask.ID)
	}
	if s.scanMgr != nil {
		s.scanMgr.wakeup()
	}
	if group.Summary == nil {
		group.Summary = map[string]any{}
	}
	group.Summary["note"] = fmt.Sprintf("已建 1 个父任务，派生 %d 个目标 × 2 阶段 = %d 个子任务，按并发上限排队", len(req.Targets), len(req.Targets)*2)
	writeJSON(w, 201, group)
}

// normalizeScanWebshell validates the optional webshell-injection settings and
// fills sensible defaults. Paths are kept relative so the same setting can be
// applied to every host discovered by the scan.
func normalizeScanWebshell(req *db.ScanTaskInput) error {
	if !req.WebshellInject {
		req.WebshellParams = map[string]any{}
		return nil
	}
	if req.WebshellParams == nil {
		req.WebshellParams = map[string]any{}
	}
	uploadPath := strings.TrimSpace(stringParam(req.WebshellParams, "upload_path"))
	if uploadPath == "" {
		return errors.New("启用 Webshell 注入时必须填写上传路径")
	}
	if !strings.HasPrefix(uploadPath, "/") {
		return errors.New("上传路径必须是以 / 开头的相对路径，例如 /upload.php")
	}
	landPath := strings.TrimSpace(stringParam(req.WebshellParams, "land_path"))
	if landPath != "" && !strings.HasPrefix(landPath, "/") {
		return errors.New("落地路径必须是以 / 开头的相对路径")
	}
	shellType := strings.ToLower(strings.TrimSpace(stringParam(req.WebshellParams, "shell_type")))
	switch shellType {
	case "":
		shellType = "php"
	case "php", "jsp", "aspx":
	default:
		return errors.New("Webshell 类型必须是 php、jsp 或 aspx")
	}
	protocol := strings.ToLower(strings.TrimSpace(stringParam(req.WebshellParams, "protocol")))
	switch protocol {
	case "":
		protocol = "v2"
	case "v2", "legacy":
	default:
		return errors.New("Webshell 协议必须是 v2 或 legacy")
	}
	password := strings.TrimSpace(stringParam(req.WebshellParams, "password"))
	if protocol == "legacy" {
		if password == "" {
			password = randomShellPassword()
		}
	} else {
		// v2 shells carry a per-shell random key inside the payload; a request
		// password has no meaning and must not be persisted in task params.
		password = ""
	}
	fieldName := strings.TrimSpace(stringParam(req.WebshellParams, "field_name"))
	if fieldName == "" {
		fieldName = "file"
	}
	req.WebshellParams["upload_path"] = uploadPath
	req.WebshellParams["land_path"] = landPath
	req.WebshellParams["shell_type"] = shellType
	req.WebshellParams["protocol"] = protocol
	req.WebshellParams["password"] = password
	req.WebshellParams["field_name"] = fieldName
	return nil
}

func randomShellPassword() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("jw%d", time.Now().UnixNano())
	}
	return "jw" + hex.EncodeToString(b)
}

// getScanAuto returns the deep tasks spawned by a scan plus their evidence.
func (s *Server) getScanAuto(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tasks, err := pg.ListDeepTasksByScan(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	records := []*db.ExploitRecord{}
	wafResults := []*db.WAFBypassResult{}
	for _, t := range tasks {
		t.Log = ""
		if rs, err := pg.ListExploitRecords(t.ID); err == nil {
			records = append(records, rs...)
		}
		if rs, err := pg.ListWAFBypassResults(t.ID); err == nil {
			wafResults = append(wafResults, rs...)
		}
	}
	writeJSON(w, 200, map[string]any{
		"tasks":       tasks,
		"records":     records,
		"waf_results": wafResults,
	})
}

func (s *Server) getScanTask(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	task, err := pg.GetScanTask(id)
	if errors.Is(err, db.ErrScanTaskNotFound) {
		writeErr(w, 404, "扫描任务不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, task)
}

func (s *Server) listScanTaskAssets(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	assets, err := pg.ListScanTaskAssets(id, atoiDefault(r.URL.Query().Get("limit"), 2000))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"assets": assets})
}

func (s *Server) listScanTaskResults(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// 两阶段流水线里结果挂在 POC 子任务名下，只查父任务会返回空列表
	// （扫描详情页看起来「一条结果都没有」，而编排却能拿到结果）。
	// 与编排用同一个 group 查询，保持两边口径一致。
	results, err := pg.ListScanTaskResultsForGroup(id, atoiDefault(r.URL.Query().Get("limit"), 2000))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

func (s *Server) cancelScanTask(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	canceled, err := pg.CancelScanTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !canceled {
		writeErr(w, 409, "任务已结束，无法停止")
		return
	}
	if s.scanMgr != nil {
		s.scanMgr.cancelTask(id)
	}
	writeJSON(w, 200, map[string]any{"canceled": true})
}

// POST /api/scans/{id}/resume — 续扫：只跑未完成/失败的分片，已完成的跳过。
// 与「重跑」的区别：重跑从头再扫一遍（结果清空）；续扫沿用同一任务与台账，接着跑。
func (s *Server) resumeScanTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	task, err := pg.GetScanTask(id)
	if errors.Is(err, db.ErrScanTaskNotFound) {
		writeErr(w, 404, "扫描任务不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	switch task.Status {
	case "queued", "running":
		writeErr(w, 409, "任务正在进行中，不需要续扫")
		return
	case "done":
		writeErr(w, 409, "任务已完成，没有待续扫的分片；要重测请用「重跑」")
		return
	}
	if !task.CanResume {
		writeErr(w, 409, "这条任务不可续扫：中断不在 POC 分片阶段（没有可接着跑的分片检查点），请用「重跑」重新开始")
		return
	}
	// 准入时现场再问一次平台策略（口径同创建/执行：只拦资产禁令）。中断期间被运营
	// 列入资产禁令的目标在这里就拒，而不是排进队列后再失败一次、还占着一轮超时预算。
	targets, err := scanner.ParseTargets(task.Targets)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if deny, warn := s.guardScanTargets(targets); deny != "" {
		writeErr(w, 400, "目标被平台拒绝，未发起续扫："+deny)
		return
	} else if warn != "" {
		log.Printf("[scan %d] 续扫准入（告警模式）：%s", id, warn)
	}
	resumed, err := pg.RequestScanResume(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !resumed {
		writeErr(w, 409, "续扫条件在检查后变了（任务被改动或分片进度已丢失），请刷新后重试")
		return
	}
	if s.scanMgr != nil {
		s.scanMgr.wakeup()
	}
	writeJSON(w, 200, map[string]any{"resumed": true})
}

func (s *Server) rerunScanTask(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	queued, err := pg.QueueScanTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !queued {
		writeErr(w, 409, "仅已结束的扫描任务可以重跑")
		return
	}
	if s.scanMgr != nil {
		s.scanMgr.wakeup()
	}
	task, err := pg.GetScanTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, task)
}

func (s *Server) deleteScanTask(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的扫描任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	deleted, err := pg.DeleteScanTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		// 区分「不存在」与「正在运行不可删」：后者给用户可操作提示。
		if running, rerr := pg.IsScanTaskRunning(id); rerr == nil && running {
			writeErr(w, 409, "任务正在运行，请先停止再删除")
			return
		}
		writeErr(w, 409, "任务不存在或无法删除")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": 1})
}

// deleteScanTasksBatch 批量删除漏扫任务。与单删同一状态口径：queued/paused/blocked
// 及全部终态可删，running 拒绝（请先停止）。只删任务及其结果/分片明细，
// 资产（assets）与发现（findings）数据独立存储，不受影响。
func (s *Server) deleteScanTasksBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &req); err != nil || len(req.IDs) == 0 {
		writeErr(w, 400, "请求格式错误")
		return
	}
	n, err := pg.DeleteScanTasks(req.IDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}
