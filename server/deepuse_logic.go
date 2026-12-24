package server

import (
	"fmt"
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

	endpoints := r.collectLogicEndpoints()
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
	r.logf(stage, "开始逻辑漏洞探测：%d 个端点（未授权/越权/认证绕过/无害上传/JS传参绕过），JS鉴权参数 %d 个", len(endpoints), len(opts.AuthParams))

	findings := scanner.LogicProbe(r.ctx, endpoints, opts)
	summary["proved"] = len(findings)

	written := 0
	byKind := map[string]int{}
	for _, f := range findings {
		if r.ctx.Err() != nil {
			break
		}
		byKind[f.Kind]++
		if r.writeLogicFinding(f) {
			written++
		}
	}
	summary["written"] = written
	summary["by_kind"] = byKind
	r.setProgress(stage, map[string]any{"endpoints": len(endpoints), "proved": len(findings), "written": written})
	r.logf(stage, "逻辑漏洞探测完成：证明 %d 条，落库 %d 条（%v）", len(findings), written, byKind)
	return "done", stage, "", summary
}

// collectLogicEndpoints 从 params.points 收端点（与注入点同形状：url/method/params/cookie/source）。
func (r *deepRun) collectLogicEndpoints() []scanner.LogicEndpoint {
	out := []scanner.LogicEndpoint{}
	seen := map[string]bool{}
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
	return out
}

// writeLogicFinding 把一条已证明的逻辑漏洞落库（finding + 原始报文 + 自动报告 + 扫描结果关联）。
func (r *deepRun) writeLogicFinding(f scanner.LogicFinding) bool {
	templateID := "logic-" + f.Kind
	name := f.Title
	severity := f.Severity
	if severity == "" {
		severity = "high"
	}
	target := f.URL
	summary := fmt.Sprintf("%s 在 %s 命中（逻辑漏洞探测 #%d）", name, target, r.task.ID)
	evidence := f.Detail + "\n\n" + f.Request + "\n" + f.Response
	key := findingDedupeKey(templateID, target)
	req := cleanHTTPText(f.Request, maxStoredHTTPRequest)
	resp := cleanHTTPText(f.Response, maxStoredHTTPResponse)

	id, created, err := r.pg.UpsertFinding(0, 0, templateID, name, severity, summary, evidence,
		fmt.Sprintf("deep:%d", r.task.ID), nil, key)
	if err != nil {
		r.logf("logic_probe", "写入逻辑漏洞发现失败 %s: %v", target, err)
		return false
	}
	if !created {
		r.logf("logic_probe", "逻辑漏洞已合并到既有发现 #%d（%s）", id, target)
	}
	if r.task.ScanTaskID != nil {
		if err := r.pg.LinkScanTaskResult(*r.task.ScanTaskID, id, db.ScanTaskResult{
			TemplateID: templateID,
			Name:       name,
			Severity:   strings.ToLower(severity),
			Host:       r.task.Target,
			MatchedAt:  target,
			Type:       "logic",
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
		Source:          fmt.Sprintf("逻辑漏洞探测任务 #%d（%s）", r.task.ID, f.Kind),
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
