package server

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/scanner"
)

// 自动漏扫（POC 自动化扫描）对 agent 侧的接入。
//
// 之前 agent 只有 verify_vulnerability（验证指定 POC/模板）和 test_waf_bypass，
// 没有「发起一次完整漏扫」的入口：任务/对话里要么直接不扫，要么只跑单点验证，
// 任务视图里看不到任何扫描记录（scan_tasks 为空）。这里补上工具，并在任务创建
// 时按目标文本自动派发一次，保证「新建任务就会扫」。

const (
	autoScanMaxTargets = 20
	autoScanDefPorts   = "top100"
	autoScanDefTimeout = 1200
)

// scanTargetRe 从自然语言里捞域名/IP（可带协议、端口、路径）。
var scanTargetRe = regexp.MustCompile(`(?i)(?:https?://)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[^\s，。；;、）)】"]*)?|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?`)

// queueAutomatedScan 建一条扫描任务并入队。校验口径与 UI 建任务一致：
// 授权清单（guardInputTargets）、资产拦截规则、目标数量上限。
// 不一致的校验（端口/POC 组合）在这里用保守默认值兜住，避免 agent 传怪参数绕过。
func (s *Server) queueAutomatedScan(targets []string, mode, minSeverity, ports string, pocIDs []int64, createFindings bool, name string) (*db.ScanTask, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("平台未就绪")
	}
	cleaned := cleanTargets(targets)
	parsed, err := scanner.ParseTargets(cleaned)
	if err != nil {
		return nil, fmt.Errorf("目标无效: %w", err)
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("没有可扫描的目标")
	}
	if len(parsed) > autoScanMaxTargets {
		return nil, fmt.Errorf("单次自动漏扫最多 %d 个目标（本次 %d 个），请分批", autoScanMaxTargets, len(parsed))
	}
	// 授权清单：与 UI 建任务同一条红线，不许绕过。
	if deny, _ := s.guardInputTargets(parsed); deny != "" {
		return nil, fmt.Errorf("目标被平台拒绝: %s", deny)
	}
	rules, err := s.m.pg.ListAssetInterceptRules()
	if err != nil {
		return nil, fmt.Errorf("加载资产拦截规则失败: %w", err)
	}
	if reason, blocked := scanTargetBlockReason(rules, parsed); blocked {
		return nil, fmt.Errorf("目标命中资产拦截规则: %s", reason)
	}

	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "auto", "selected", "full":
	case "":
		mode = "auto"
	default:
		return nil, fmt.Errorf("扫描模式必须是 auto、selected 或 full")
	}
	minSeverity = strings.ToLower(strings.TrimSpace(minSeverity))
	if minSeverity == "" {
		minSeverity = "medium"
	}
	if severityRank(minSeverity) < 2 {
		return nil, fmt.Errorf("最低危险等级必须是 low、medium、high 或 critical")
	}
	ports = strings.TrimSpace(ports)
	if ports == "" {
		ports = autoScanDefPorts
	}
	if _, err := scanner.ParsePortSpec(ports); err != nil {
		return nil, fmt.Errorf("端口范围无效: %w", err)
	}
	var pocs []int64
	if mode == "selected" {
		pocs = uniqueIDs(pocIDs)
		if len(pocs) == 0 {
			return nil, fmt.Errorf("mode=selected 需要至少一个 POC（也可改用 mode=auto 自动匹配）")
		}
	}
	raws := make([]string, 0, len(parsed))
	for _, t := range parsed {
		raws = append(raws, t.Raw)
	}
	if strings.TrimSpace(name) == "" {
		name = "自动漏扫 " + time.Now().Format("01-02 15:04") + " " + parsed[0].Raw
	}
	task, err := s.m.pg.CreateScanTask(db.ScanTaskInput{
		Name:           strings.TrimSpace(name),
		Targets:        raws,
		Mode:           mode,
		POCIDs:         pocs,
		Ports:          ports,
		MinSeverity:    minSeverity,
		Fingerprint:    mode == "auto",
		CreateFindings: createFindings,
		RateLimit:      50,
		Concurrency:    25,
		TimeoutSeconds: autoScanDefTimeout,
	})
	if err != nil {
		return nil, err
	}
	if s.scanMgr != nil {
		s.scanMgr.wakeup()
	}
	return task, nil
}

// extractScanTargets 从任务描述/目标里捞可扫描目标，去重后交给 ParseTargets 校验。
// 只保留能解析成域名/IP 的，自然语言里的普通词不会进队列。
func extractScanTargets(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range scanTargetRe.FindAllString(text, -1) {
		t := strings.TrimSpace(strings.TrimRight(m, ".,;，。；、"))
		t = strings.TrimSuffix(t, "/")
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	// 只保留解析成功的（过滤版本号、文件名这类假目标）。
	parsed, err := scanner.ParseTargets(out)
	if err != nil {
		return nil
	}
	keep := make([]string, 0, len(parsed))
	for _, p := range parsed {
		keep = append(keep, p.Raw)
	}
	return keep
}

// toolRunAutomatedScan 让 agent 主动发起一次 POC 自动化漏扫。
// 与 UI 建任务走同一条落库路径，所以任务视图里能看到、结果算入发现。
func (s *Server) toolRunAutomatedScan() actool.CoreTool {
	return wrTool("run_automated_scan",
		"对已授权目标发起一次 POC 自动化漏扫（nuclei 全量匹配 + 指纹 + 基线弱口令）。任务/对话里需要主动扫描时调用；"+
			"会创建一条可见的扫描任务并写发现。默认 mode=auto（先识别指纹再匹配 POC，与既有预扫同口径）、写发现开、最低等级 medium；"+
			"没有全量模板模式——平台一贯是「指纹 → 匹配 POC → 跑」，不要试图绕过指纹直接全跑。"+
			"同一目标不要重复发起，先看已有扫描结果。",
		objSchema(map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "目标列表（域名/IP/URL，最多 20 个）",
			},
			"mode": map[string]any{
				"type":        "string",
				"enum":        []string{"auto", "selected"},
				"description": "auto=先识别指纹再匹配 POC（默认，与平台既有预扫同一口径）；selected=只跑指定的 poc_ids。不提供全量模式：模板全跑既慢又偏离指纹驱动的设计",
			},
			"poc_ids": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "integer"},
				"description": "mode=selected 时的 POC 编号列表",
			},
			"min_severity": strParam("最低危险等级：low/medium/high/critical（默认 medium）"),
			"ports":        strParam("端口范围：web/top100/top1000（默认 top100）"),
			"create_findings": map[string]any{
				"type":        "boolean",
				"description": "是否把命中写成发现（默认 true；只摸底不想留痕时传 false）",
			},
			"name": strParam("任务名称（可省略，自动生成）"),
		}, "targets"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Targets        []string `json:"targets"`
				Mode           string   `json:"mode"`
				POCIDs         []int64  `json:"poc_ids"`
				MinSeverity    string   `json:"min_severity"`
				Ports          string   `json:"ports"`
				CreateFindings *bool    `json:"create_findings"`
				Name           string   `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if len(a.Targets) == 0 {
				return actool.Errorf("targets 至少给一个目标"), nil
			}
			writeFind := true
			if a.CreateFindings != nil {
				writeFind = *a.CreateFindings
			}
			task, err := s.queueAutomatedScan(a.Targets, a.Mode, a.MinSeverity, a.Ports, a.POCIDs, writeFind, a.Name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"scan_task_id":    task.ID,
				"name":            task.Name,
				"mode":            task.Mode,
				"targets":         task.Targets,
				"min_severity":    task.MinSeverity,
				"create_findings": task.CreateFindings,
				"status":          task.Status,
				"hint":            "扫描在后台执行；用 get_scan_auto 查自动验证进度，或在「发现」里看命中。同一目标不要重复发起。",
			})
		})
}
