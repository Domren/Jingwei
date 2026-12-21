package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/internal/tmpstore"
	"github.com/Domren/jingwei/pocparse"
	"github.com/Domren/jingwei/scanner"
)

const (
	maxPOCUploadBytes  = 2 << 20
	maxPOCRunTemplates = 200
	maxPOCRunOutput    = 8 << 20
	// maxPOCScanBody 限制任务模式请求体：目标与资产 ID 都不设上限，但请求体本身要有界。
	maxPOCScanBody = 8 << 20
)

func (s *Server) pgListPOCs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	f := db.POCFilter{
		Query:    strings.TrimSpace(q.Get("q")),
		Severity: strings.TrimSpace(q.Get("severity")),
		Source:   strings.TrimSpace(q.Get("source")),
		Protocol: strings.TrimSpace(q.Get("protocol")),
		Page:     atoiDefault(q.Get("page"), 0),
		Size:     atoiDefault(q.Get("size"), 50),
	}
	switch q.Get("enabled") {
	case "true":
		v := true
		f.Enabled = &v
	case "false":
		v := false
		f.Enabled = &v
	}
	items, total, err := pg.ListPOCTemplates(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	attachCatalogMeta(pg, items)
	writeJSON(w, 200, map[string]any{"pocs": items, "total": total})
}

func (s *Server) pgPOCStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.POCStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, stats)
}

func (s *Server) pgGetPOC(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 POC ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, err := pg.GetPOCTemplate(id)
	if errors.Is(err, db.ErrPOCNotFound) {
		writeErr(w, 404, "POC 不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tmp := []db.POCTemplate{*p}
	attachCatalogMeta(pg, tmp)
	*p = tmp[0]
	writeJSON(w, 200, p)
}

// attachCatalogMeta 把 poc_catalog 的厂商/指纹/分类/置信度挂到模板上，
// 让「官方 nuclei」与「国产采集」在同一个 POC 库里一起展示。
// CVE 采集（cve_poc）同样写 poc_catalog，一并回填，并在 cve_id 缺失时用目录里的编号补齐。
func attachCatalogMeta(pg *db.DB, items []db.POCTemplate) {
	if pg == nil || len(items) == 0 {
		return
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		if it.Source == "cn_catalog" || it.Source == "cve_poc" {
			ids = append(ids, it.TemplateID)
		}
	}
	if len(ids) == 0 {
		return
	}
	meta, err := pg.POCCatalogByTemplateIDs(ids)
	if err != nil {
		return
	}
	for i := range items {
		if e, ok := meta[items[i].TemplateID]; ok {
			items[i].Vendor = strings.TrimSpace(e.Vendor)
			items[i].Fingerprint = strings.TrimSpace(e.Fingerprint)
			items[i].Category = strings.TrimSpace(e.Category)
			items[i].Confidence = e.Confidence
			if strings.TrimSpace(items[i].CVEID) == "" && strings.TrimSpace(e.CVEID) != "" {
				items[i].CVEID = strings.ToUpper(strings.TrimSpace(e.CVEID))
			}
		}
	}
}

func (s *Server) pgCreatePOC(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPOCUploadBytes)
	var req struct {
		Content   string `json:"content"`
		Source    string `json:"source"`
		SourceURL string `json:"source_url"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误或内容超过 2MB")
		return
	}
	tpl, err := pocparse.Parse([]byte(req.Content), "")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "manual"
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, err := pg.CreatePOCTemplate(tpl, source, strings.TrimSpace(req.SourceURL))
	if errors.Is(err, db.ErrPOCDuplicate) {
		writeErr(w, 409, "模板 ID 已存在："+tpl.TemplateID)
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, p)
}

func (s *Server) pgUpdatePOC(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 POC ID")
		return
	}
	var req struct {
		Name        *string `json:"name"`
		Severity    *string `json:"severity"`
		Description *string `json:"description"`
		Enabled     *bool   `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeErr(w, 400, "名称不能为空")
			return
		}
		req.Name = &name
	}
	if req.Severity != nil {
		sev := strings.ToLower(strings.TrimSpace(*req.Severity))
		switch sev {
		case "info", "low", "medium", "high", "critical", "unknown":
			req.Severity = &sev
		default:
			writeErr(w, 400, "无效的危险等级")
			return
		}
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, err := pg.UpdatePOCTemplate(id, req.Name, req.Severity, req.Description, req.Enabled)
	if errors.Is(err, db.ErrPOCNotFound) {
		writeErr(w, 404, "POC 不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) pgDeletePOC(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 POC ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	deleted, err := pg.DeletePOCTemplate(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "POC 不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": 1})
}

type pocRunResult struct {
	TemplateID string `json:"template_id"`
	Name       string `json:"name"`
	Severity   string `json:"severity"`
	Host       string `json:"host"`
	MatchedAt  string `json:"matched_at"`
	Type       string `json:"type"`
	Timestamp  string `json:"timestamp"`
	Curl       string `json:"curl_command,omitempty"`
}

// pgRunPOCs executes selected nuclei templates against the supplied targets.
// It runs inside the application container (same sandbox as agent bash), so
// templates get the same trust model as any other tool input.
func (s *Server) pgRunPOCs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs            []int64  `json:"ids"`
		Targets        []string `json:"targets"`
		TimeoutSeconds int      `json:"timeout_seconds"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	ids := uniqueIDs(req.IDs)
	if len(ids) == 0 {
		writeErr(w, 400, "请至少选择一个 POC")
		return
	}
	if len(ids) > maxPOCRunTemplates {
		writeErr(w, 400, fmt.Sprintf("单次最多执行 %d 个 POC", maxPOCRunTemplates))
		return
	}
	targets := cleanTargets(req.Targets)
	if len(targets) == 0 {
		writeErr(w, 400, "请至少填写一个目标")
		return
	}
	// 2026-12-18：同步执行不再限制目标数（原先 50 个）。目标多时建议走
	// POST /api/pocs/scan 任务模式：目标不设上限、由队列按并发慢慢排队、结果自动入库。
	timeout := req.TimeoutSeconds
	if timeout <= 0 {
		timeout = 180
	}
	if timeout < 10 {
		timeout = 10
	}
	if timeout > 600 {
		timeout = 600
	}

	pg := s.pg(w)
	if pg == nil {
		return
	}
	templates, err := pg.POCTemplatesByIDs(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(templates) == 0 {
		writeErr(w, 400, "未找到可用模板（可能已被禁用）")
		return
	}
	runnable := templates[:0]
	for _, tpl := range templates {
		if tpl.Protocol != "workflow" {
			runnable = append(runnable, tpl)
		}
	}
	if len(runnable) == 0 {
		writeErr(w, 400, "所选模板均为 workflow（工作流），暂不支持在此直接执行")
		return
	}
	templates = runnable

	nuclei, err := exec.LookPath("nuclei")
	if err != nil {
		writeErr(w, 503, "nuclei 未安装：请重新构建镜像，或在宿主机安装 nuclei 后重启服务")
		return
	}

	tmp, err := tmpstore.Make(s.m.dir, tmpstore.KindWork, "poc-*")
	if err != nil {
		writeErr(w, 500, "创建临时目录失败: "+err.Error())
		return
	}
	defer os.RemoveAll(tmp)

	targetFile := filepath.Join(tmp, "targets.txt")
	if err := os.WriteFile(targetFile, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		writeErr(w, 500, "写入目标失败: "+err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Second)
	defer cancel()

	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = maxPOCRunOutput, 256<<10
	runGroup := func(dir string, tpls []scanner.NucleiTemplate, dast bool) error {
		tplDir := filepath.Join(tmp, dir)
		if err := os.Mkdir(tplDir, 0o700); err != nil {
			return err
		}
		for i, tpl := range tpls {
			name := fmt.Sprintf("%03d-%s.yaml", i, safeFilePart(tpl.ID))
			if err := os.WriteFile(filepath.Join(tplDir, name), []byte(tpl.Content), 0o600); err != nil {
				return fmt.Errorf("写入模板失败: %w", err)
			}
		}
		args := []string{
			"-t", tplDir,
			"-l", targetFile,
			"-jsonl",
			"-silent",
			"-no-color",
			"-disable-update-check",
			"-no-interactsh",
			"-rate-limit", "50",
			"-concurrency", "25",
			"-timeout", "10",
			"-retries", "1",
		}
		// The two template kinds cannot share an invocation: -dast loads only
		// fuzzing templates, and without it they are disabled as default.
		if dast {
			args = append(args, "-dast")
		}
		cmd := exec.CommandContext(ctx, nuclei, args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		return cmd.Run()
	}

	in := make([]scanner.NucleiTemplate, 0, len(templates))
	for _, tpl := range templates {
		in = append(in, scanner.NucleiTemplate{ID: tpl.TemplateID, Content: tpl.Content})
	}
	// Browser-driven templates load only under -headless, which downloads
	// Chromium at scan time; drop them instead of letting nuclei exit with
	// "no templates provided for scan".
	in, headlessSkipped := scanner.RunnableTemplates(in)
	if len(in) == 0 {
		writeErr(w, 400, "所选模板均为 headless 浏览器模板，需安装浏览器并以 -headless 运行，暂不支持在此直接执行")
		return
	}
	legacy, dastTemplates := scanner.SplitDASTTemplates(in)

	started := time.Now()
	var runErr error
	for _, g := range []struct {
		dir  string
		tpls []scanner.NucleiTemplate
		dast bool
	}{{"legacy", legacy, false}, {"dast", dastTemplates, true}} {
		if len(g.tpls) == 0 || ctx.Err() != nil {
			continue
		}
		if err := runGroup(g.dir, g.tpls, g.dast); err != nil && runErr == nil {
			runErr = err
		}
	}
	elapsed := time.Since(started)
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)

	results := parseNucleiJSONL(stdout.String())
	resp := map[string]any{
		"ok":               runErr == nil,
		"results":          results,
		"result_count":     len(results),
		"stdout":           stdout.String(),
		"stderr":           stderr.String(),
		"elapsed_ms":       elapsed.Milliseconds(),
		"timed_out":        timedOut,
		"template_count":   len(in),
		"target_count":     len(targets),
		"headless_skipped": headlessSkipped,
	}
	if runErr != nil {
		if timedOut {
			resp["error"] = fmt.Sprintf("执行超时（%ds），已终止", timeout)
		} else if exitErr, ok := runErr.(*exec.ExitError); ok {
			resp["error"] = fmt.Sprintf("nuclei 退出码 %d", exitErr.ExitCode())
		} else {
			resp["error"] = runErr.Error()
		}
	}
	writeJSON(w, 200, resp)
}

// pgScanPOCs 把「选中的 POC × 目标/资产」变成一个可长期运行的漏扫任务：
// 一个父任务汇总，每个目标一个子任务，目标数不设上限；子任务进 poc_run 队列，
// 默认 4 个并发，一个跑完再放下一个。命中结果落 findings + 扫描结果并关联资产。
func (s *Server) pgScanPOCs(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxPOCScanBody)
	var req struct {
		IDs            []int64  `json:"ids"`
		Targets        []string `json:"targets"`
		AssetIDs       []int64  `json:"asset_ids"`
		Name           string   `json:"name"`
		TimeoutSeconds int      `json:"timeout_seconds"`
		Concurrency    int      `json:"concurrency"`
		RateLimit      int      `json:"rate_limit"`
		Proxy          string   `json:"proxy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ids := uniqueIDs(req.IDs)
	if len(ids) == 0 {
		writeErr(w, 400, "请至少选择一个 POC")
		return
	}
	if len(ids) > maxScanPOCs {
		writeErr(w, 400, fmt.Sprintf("单次最多选择 %d 个 POC", maxScanPOCs))
		return
	}
	targets := cleanTargets(req.Targets)
	assetTargets, err := pocTargetsFromAssets(pg, uniqueIDs(req.AssetIDs))
	if err != nil {
		writeErr(w, 500, "读取资产失败: "+err.Error())
		return
	}
	targets = cleanTargets(append(targets, assetTargets...))
	if len(targets) == 0 {
		writeErr(w, 400, "请至少填写一个目标或选择一个资产")
		return
	}
	parsed, err := scanner.ParseTargets(targets)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if deny, _ := s.guardScanTargets(parsed); deny != "" {
		writeErr(w, 400, "目标被平台拒绝，未创建任务："+deny)
		return
	}
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		writeErr(w, 500, "加载资产拦截规则失败: "+err.Error())
		return
	}
	if reason, blocked := scanTargetBlockReason(rules, parsed); blocked {
		writeErr(w, 400, "目标命中资产拦截规则，已拒绝创建："+reason)
		return
	}
	templates, err := pg.POCTemplatesByIDs(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	runnable := 0
	for _, tpl := range templates {
		if tpl.Protocol != "workflow" {
			runnable++
		}
	}
	if runnable == 0 {
		writeErr(w, 400, "所选 POC 不存在、已禁用或均为 workflow")
		return
	}

	timeout := req.TimeoutSeconds
	if timeout <= 0 {
		timeout = 1200
	}
	if timeout < 30 {
		timeout = 30
	}
	if timeout > 7200 {
		timeout = 7200
	}
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 25
	}
	if concurrency > 100 {
		concurrency = 100
	}
	rateLimit := req.RateLimit
	if rateLimit <= 0 {
		rateLimit = 50
	}
	if rateLimit > 1000 {
		rateLimit = 1000
	}
	proxy := strings.TrimSpace(req.Proxy)
	if proxy != "" {
		normalized, err := scanner.NormalizeProxyURL(proxy)
		if err != nil {
			writeErr(w, 400, "代理地址无效："+err.Error())
			return
		}
		proxy = normalized
	}
	name := strings.TrimSpace(req.Name)
	// 只用解析通过的目标建任务：ParseTargets 会跳过无效输入（只记日志），
	// 若仍按原始清单建子任务，那几条会在执行时各自失败，白占队列名额。
	valid := make([]string, 0, len(parsed))
	for _, t := range parsed {
		valid = append(valid, t.Raw)
	}
	if len(valid) == 0 {
		writeErr(w, 400, "没有可扫描的有效目标")
		return
	}
	skipped := len(targets) - len(valid)
	if name == "" {
		name = fmt.Sprintf("POC 漏扫 %s · %d 个目标 × %d 个 POC",
			time.Now().Format("01-02 15:04"), len(valid), runnable)
	}

	// 父任务只做汇总：不进队列，进度由子任务聚合。
	base := db.ScanTaskInput{
		Name:           name,
		Targets:        valid,
		Mode:           "selected",
		POCIDs:         ids,
		Ports:          "web",
		MinSeverity:    "", // 手工选中的 POC 不再按等级过滤，避免把用户明确选的模板悄悄丢掉
		Fingerprint:    false,
		CreateFindings: true,
		Proxy:          proxy,
		RateLimit:      rateLimit,
		Concurrency:    concurrency,
		TimeoutSeconds: timeout,
		QueueClass:     db.ScanQueueClassPocRun,
	}
	group := base
	group.IsGroup = true
	parent, err := pg.CreateScanTask(group)
	if err != nil {
		writeErr(w, 500, "创建扫描父任务失败: "+err.Error())
		return
	}
	created := 0
	for i, target := range valid {
		one := base
		one.IsGroup = false
		one.ParentID = parent.ID
		one.Targets = []string{target}
		one.Phase = "poc"
		one.Name = fmt.Sprintf("%s [%d/%d] %s", name, i+1, len(valid), target)
		if _, err := pg.CreateScanTaskDirectPOC(one); err != nil {
			log.Printf("[poc-scan] 创建 POC 子任务失败（第 %d 个）: %v", i+1, err)
			continue
		}
		created++
	}
	if created == 0 {
		writeErr(w, 500, "创建 POC 子任务失败：没有任何目标入队")
		return
	}
	if s.scanMgr != nil {
		s.scanMgr.wakeup()
	}
	if parent.Summary == nil {
		parent.Summary = map[string]any{}
	}
	parent.Summary["note"] = fmt.Sprintf("已建 1 个父任务，派生 %d 个纯 POC 子任务，队列并发 %d（设置项 poc_run_concurrency）",
		created, s.pocRunConcurrency())
	resp := map[string]any{
		"task":           parent,
		"target_count":   created,
		"template_count": runnable,
		"concurrency":    s.pocRunConcurrency(),
		"queue_class":    db.ScanQueueClassPocRun,
	}
	if skipped > 0 {
		// 无效目标不静默消失：明确告诉调用方有多少条被跳过。
		resp["skipped_targets"] = skipped
	}
	writeJSON(w, 201, resp)
}

// pocRunConcurrency 暴露给接口的纯 POC 漏扫队列并发（默认 4）。
func (s *Server) pocRunConcurrency() int {
	if s == nil || s.scanMgr == nil {
		return defaultPocRunConcurrency
	}
	return s.scanMgr.pocRunConcurrencyLimit()
}

// pocTargetsFromAssets 把选中的资产展开成扫描目标：Web/应用/接口资产用 URL，
// 只有 IP+端口的服务资产补 http://ip:port，域名与 IP 资产补 http:// 形式。
// 纯 POC 模式只做轻量 HTTP 探测，非 Web 资产探测不通会被自动跳过，不会误报。
func pocTargetsFromAssets(pg *db.DB, ids []int64) ([]string, error) {
	if pg == nil || len(ids) == 0 {
		return nil, nil
	}
	assets, err := pg.Assets().GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(assets))
	for _, a := range assets {
		if a == nil {
			continue
		}
		switch {
		case strings.TrimSpace(a.URL) != "":
			out = append(out, strings.TrimSpace(a.URL))
		case strings.TrimSpace(a.IP) != "" && a.Port != nil && *a.Port > 0:
			out = append(out, fmt.Sprintf("http://%s:%d", strings.TrimSpace(a.IP), *a.Port))
		case strings.TrimSpace(a.Domain) != "":
			out = append(out, "http://"+strings.TrimSpace(a.Domain))
		case strings.TrimSpace(a.IP) != "":
			out = append(out, "http://"+strings.TrimSpace(a.IP))
		}
	}
	return out, nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	remain := b.limit - b.buf.Len()
	if remain <= 0 {
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = b.buf.Write(p[:remain])
		_, _ = b.buf.WriteString("\n…（输出已截断）")
		b.limit = 0
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string { return b.buf.String() }

func uniqueIDs(ids []int64) []int64 {
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func cleanTargets(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		for _, field := range strings.Fields(raw) {
			field = strings.TrimSpace(field)
			if field == "" {
				continue
			}
			if _, ok := seen[field]; ok {
				continue
			}
			seen[field] = struct{}{}
			out = append(out, field)
		}
	}
	return out
}

func safeFilePart(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r == 0 || r == ' ' {
			return '-'
		}
		return r
	}, s)
	if len(s) > 120 {
		s = s[:120]
	}
	if s == "" {
		return "template"
	}
	return s
}

func parseNucleiJSONL(raw string) []pocRunResult {
	out := []pocRunResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		r := pocRunResult{
			TemplateID: asString(m["template-id"]),
			Host:       asString(m["host"]),
			MatchedAt:  asString(m["matched-at"]),
			Type:       asString(m["type"]),
			Timestamp:  asString(m["timestamp"]),
			Curl:       asString(m["curl-command"]),
		}
		if info, ok := m["info"].(map[string]any); ok {
			r.Name = asString(info["name"])
			r.Severity = asString(info["severity"])
		}
		out = append(out, r)
	}
	return out
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return ""
	}
}
