package server

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"
)

// 流量保留规则（2026-12-19）：命中漏洞的证据流量 + 任务步骤流量保留，
// 其余超过保留期（默认 24 小时）清理。
//
//   - 证据流量：绑定发现时已把请求/响应头复制进 PG 的 traffic_evidence_snapshots，
//     这里再把原始流量 ID 交给清理器保活。
//   - 步骤流量：任务级流量缓冲（internal/trafficbuf）自己管——任务窗口内保留、
//     任务结束清理、被提升为证据的永久保留，录制代理索引里没有任务归属，不参与。
const (
	settingTrafficRetentionHours = "traffic_retention_hours"
	defaultTrafficRetentionHours = 24
	minTrafficRetentionHours     = 1
	maxTrafficRetentionHours     = 24 * 365
)

// trafficRetentionHours 读保留期（小时）。越界值收敛到默认 24。
func (s *Server) trafficRetentionHours() int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return defaultTrafficRetentionHours
	}
	v, ok, _ := s.m.pg.GetSetting(settingTrafficRetentionHours)
	if !ok {
		return defaultTrafficRetentionHours
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < minTrafficRetentionHours || n > maxTrafficRetentionHours {
		return defaultTrafficRetentionHours
	}
	return n
}

// runTrafficPrune 每小时清理一次超期流量；启动时先跑一次，把历史积压清掉。
func (s *Server) runTrafficPrune(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.pruneTraffic()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pruneTraffic()
		}
	}
}

// pruneTraffic 执行一次清理：保留证据流量，其余删除 cutoff 之前的记录。
func (s *Server) pruneTraffic() {
	tr := s.m.Traffic()
	if tr == nil {
		return // 流量录制未启用
	}
	hours := s.trafficRetentionHours()
	keep, err := s.m.pg.TrafficEvidenceSourceIDs()
	if err != nil {
		log.Printf("[traffic] 读证据流量失败，跳过本轮清理：%v", err)
		return
	}
	cutoff := time.Now().Add(-time.Duration(hours) * time.Hour).Unix()
	n, err := tr.PruneOlderThan(cutoff, keep)
	if err != nil {
		log.Printf("[traffic] 清理超期流量失败：%v", err)
		return
	}
	if n > 0 {
		log.Printf("[traffic] 清理 %d 条超过 %d 小时的流量（保活证据流量 %d 条）", n, hours, len(keep))
	}
}
