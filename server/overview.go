package server

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
)

// bootTime 记录进程启动时刻，overview 用它报 uptime。包级变量，进程内恒定。
var bootTime = time.Now()

// 全局追踪（overview）：平台内置的「所有工作单元」实时状态面板数据源。
//
// 覆盖三类工作单元：渗透任务（含对话编排）、POC 漏扫批次、子域名枚举任务。
// 一次请求把三类列表与状态计数一起吐给前端，实时性由前端 5 秒轮询保证；
// 以后要换成 SSE 推送，这里的数据组装逻辑可以原样复用。
//
// 为什么聚合成一个端点：追踪页关心的是「平台此刻整体在干什么」，三类单元分别
// 拉三次会让页面状态各自为政（某一类失败时页面出现三个不同的报错时刻）；
// 聚合后前端只有一个数据时刻，进度条、ETA、汇总卡才能对齐到同一瞬间。

func overviewCounts[T any](items []T, status func(T) string) map[string]int {
	m := map[string]int{}
	for _, it := range items {
		k := status(it)
		if k == "" {
			k = "unknown"
		}
		m[k]++
	}
	return m
}

func overviewRank(status string) int {
	switch status {
	case "running", "queued":
		return 0
	case "paused":
		return 1
	case "failed", "timeout", "budget", "canceled":
		return 2
	default:
		return 3
	}
}

// truncateRunes 按字符截断，避免把整段 description/goal 塞进列表响应。
func truncateRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func (s *Server) overviewHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}

	// 渗透任务：全部转 DTO，活跃的排前面。状态用 resolvedTaskStatus 派生（与任务页一致），
	// 不再用内存里的 t.Status——编排运行中内存状态可能滞后于数据库/意图状态。
	tasks := s.m.List()
	dtos := make([]TaskDTO, 0, len(tasks))
	for _, t := range tasks {
		if t == nil {
			continue
		}
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		// 列表只需要可读的短摘要：保留截断后的描述/目标，供活跃任务行与任务表展示，
		// 同时避免 1200+ 条任务的全文撑爆响应。
		dto.Description = truncateRunes(dto.Description, 120)
		dto.Goal = truncateRunes(dto.Goal, 120)
		dtos = append(dtos, dto)
	}
	sort.SliceStable(dtos, func(i, j int) bool {
		if overviewRank(dtos[i].Status) != overviewRank(dtos[j].Status) {
			return overviewRank(dtos[i].Status) < overviewRank(dtos[j].Status)
		}
		return dtos[i].ID > dtos[j].ID
	})
	// 计数必须覆盖全部任务，但 items 只需够仪表盘展示的最近若干条。
	// 此前把 1231 条任务（含 description/goal 全文）整包下发，响应 ~1.9MB、耗时 6s+，
	// 而仪表盘每 5 秒轮询一次，请求必然堆积超时；前端 catch 静默后停在空数组，
	// 界面于是显示「活跃任务 0/0、暂无任务」——数据其实一直在。
	taskCounts := overviewCounts(dtos, func(t TaskDTO) string { return t.Status })
	const overviewTaskItems = 40
	if len(dtos) > overviewTaskItems {
		dtos = dtos[:overviewTaskItems]
	}

	// POC 漏扫批次：只看顶层工作单元（is_group 父任务 + 非 prescan 的普通顶层任务），
	// 子任务在 SQL 里一次性聚合出派生状态。此前用 ListScanTasks(200) 取最新 200 条，
	// 结果全是 prescan 叶子行（done），全局追踪的漏扫计数因此永远只有「完成 200」。
	scanGroups, scanErr := pg.TopLevelScanGroups()
	if scanErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "漏扫统计暂时不可用"})
		return
	}
	scanCounts := overviewCounts(scanGroups, func(t *db.ScanTask) string { return t.Status })
	// 列表排序：活跃（running/queued）优先，其次按 id 倒序；截断到 50 条。
	sortedScans := make([]*db.ScanTask, len(scanGroups))
	copy(sortedScans, scanGroups)
	sort.SliceStable(sortedScans, func(i, j int) bool {
		ri, rj := overviewRank(sortedScans[i].Status), overviewRank(sortedScans[j].Status)
		if ri != rj {
			return ri < rj
		}
		return sortedScans[i].ID > sortedScans[j].ID
	})
	const overviewScanItems = 50
	if len(sortedScans) > overviewScanItems {
		sortedScans = sortedScans[:overviewScanItems]
	}

	// 子域名枚举任务：列表取最近 100 条，计数用全量 SQL 聚合。
	subs, subErr := pg.ListSubdomainTasks(100, "")
	if subErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "子域名任务暂时不可用"})
		return
	}
	subCounts, subCountErr := pg.SubdomainTaskCounts()
	if subCountErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "子域名统计暂时不可用"})
		return
	}
	subItems := make([]*db.SubdomainTask, 0, len(subs))
	subItems = append(subItems, subs...)

	// 全表发现口径：确认发现/严重度分档来自 findings 全表聚合（含归档任务），
	// 不再用「最近 24h 批次 summary」累加（那既不是全量，也不是已确认）。
	findingsStats, fErr := pg.FindingStats()
	if fErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "发现统计暂时不可用"})
		return
	}
	distinctStats, dErr := pg.DistinctFindingStats("")
	if dErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "去重统计暂时不可用"})
		return
	}
	scanResultStats, srErr := pg.ScanResultGlobalStats()
	if srErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "扫描结果统计暂时不可用"})
		return
	}

	writeJSON(w, 200, map[string]any{
		"ts": time.Now().UnixMilli(),
		"server": map[string]any{
			"version":     BuildVersion,
			"uptime_secs": int64(time.Since(bootTime).Seconds()),
		},
		"tasks": map[string]any{
			"items":  dtos,
			"counts": taskCounts,
		},
		"scans": map[string]any{
			"items":  sortedScans,
			"counts": scanCounts,
			"total":  len(scanGroups),
		},
		"subdomains": map[string]any{
			"items":  subItems,
			"counts": subCounts,
		},
		"findings": map[string]any{
			"total":              findingsStatsTotal(findingsStats),
			"pending":            findingsStatsPending(findingsStats),
			"confirmed":          findingsStatsConfirmed(findingsStats),
			"confirmed_critical": findingsStatsConfirmedSeverity(findingsStats, "critical"),
			"confirmed_high":     findingsStatsConfirmedSeverity(findingsStats, "high"),
			"confirmed_medium":   findingsStatsConfirmedSeverity(findingsStats, "medium"),
			"confirmed_low":      findingsStatsConfirmedSeverity(findingsStats, "low"),
			"critical":           findingsStatsSeverity(findingsStats, "critical"),
			"high":               findingsStatsSeverity(findingsStats, "high"),
			"medium":             findingsStatsSeverity(findingsStats, "medium"),
			"low":                findingsStatsSeverity(findingsStats, "low"),
			"distinct_total":     distinctStatsTotal(distinctStats),
		},
		"scan_results": scanResultStats,
	})
}

func findingsStatsTotal(st *db.FindingStats) int {
	if st == nil {
		return 0
	}
	return st.Total
}

func findingsStatsPending(st *db.FindingStats) int {
	if st == nil {
		return 0
	}
	return st.Pending
}

func findingsStatsConfirmed(st *db.FindingStats) int {
	if st == nil {
		return 0
	}
	return st.Confirmed
}

func findingsStatsConfirmedSeverity(st *db.FindingStats, sev string) int {
	if st == nil {
		return 0
	}
	switch sev {
	case "critical":
		return st.ConfirmedCritical
	case "high":
		return st.ConfirmedHigh
	case "medium":
		return st.ConfirmedMedium
	case "low":
		return st.ConfirmedLow
	}
	return 0
}

func findingsStatsSeverity(st *db.FindingStats, sev string) int {
	if st == nil {
		return 0
	}
	switch sev {
	case "critical":
		return st.Critical
	case "high":
		return st.High
	case "medium":
		return st.Medium
	case "low":
		return st.Low
	}
	return 0
}

func distinctStatsTotal(st *db.FindingDistinctStats) int {
	if st == nil {
		return 0
	}
	return st.Total
}
