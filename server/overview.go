package server

import (
	"net/http"
	"sort"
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
	case "failed", "timeout", "budget":
		return 2
	default:
		return 3
	}
}

func (s *Server) overviewHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}

	// 渗透任务：全部转 DTO，活跃的排前面。
	tasks := s.m.List()
	dtos := make([]TaskDTO, 0, len(tasks))
	for _, t := range tasks {
		if t == nil {
			continue
		}
		dtos = append(dtos, taskDTO(t, t.Status))
	}
	sort.SliceStable(dtos, func(i, j int) bool {
		if overviewRank(dtos[i].Status) != overviewRank(dtos[j].Status) {
			return overviewRank(dtos[i].Status) < overviewRank(dtos[j].Status)
		}
		return dtos[i].ID > dtos[j].ID
	})

	// POC 漏扫批次：最近的批次（批量漏扫动辄上百批，取 200 足够页面展示）。
	scans, _, scanErr := pg.ListScanTasks(200, 0)
	if scanErr != nil {
		scans = nil
	}

	// 子域名枚举任务。
	subs, subErr := pg.ListSubdomainTasks(100)
	if subErr != nil {
		subs = nil
	}

	scanItems := make([]*db.ScanTask, 0, len(scans))
	scanItems = append(scanItems, scans...)
	subItems := make([]*db.SubdomainTask, 0, len(subs))
	subItems = append(subItems, subs...)

	writeJSON(w, 200, map[string]any{
		"ts": time.Now().UnixMilli(),
		"server": map[string]any{
			"version":     BuildVersion,
			"uptime_secs": int64(time.Since(bootTime).Seconds()),
		},
		"tasks": map[string]any{
			"items":  dtos,
			"counts": overviewCounts(dtos, func(t TaskDTO) string { return t.Status }),
		},
		"scans": map[string]any{
			"items":  scanItems,
			"counts": overviewCounts(scanItems, func(t *db.ScanTask) string { return t.Status }),
		},
		"subdomains": map[string]any{
			"items":  subItems,
			"counts": overviewCounts(subItems, func(t *db.SubdomainTask) string { return t.Status }),
		},
	})
}
