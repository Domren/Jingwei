package server

import (
	"sync"
	"time"
)

// tasksPerLiveLLM 是并发口径：一个「存活」的 LLM 配置供 1 个任务同时跑。
// 用户口径（2026-12-16）：每个 LLM 配 1 个任务；LLM 失效 → 它的 1 个槽消失，任务排队；
// LLM 恢复 → 该配置重新贡献 1 个槽，排队的任务按 FIFO 自动补位。
const tasksPerLiveLLM = 1

// liveCapCacheTTL 是存活 LLM 计数的缓存时间。调度器每 5 秒对账一次，这里取 2 秒：
// 既避免每次准入都查库 + 遍历 provider 缓存，又能让「LLM 挂掉/恢复」在半步 tick 内生效。
const liveCapCacheTTL = 2 * time.Second

type liveCapCache struct {
	mu   sync.Mutex
	at   time.Time
	val  int
	ok   bool
	hits int
}

// liveLLMCapacity 返回当前应允许同时运行的任务数 = 存活 LLM 数 × tasksPerLiveLLM。
//
// 「存活」的定义（三者同时满足）：
//  1. 在轮询池内：有 api_key，且是激活配置或未被 pool_exclude 排除；
//  2. 能构建出 provider（profile 配置本身可用）；
//  3. 未处于熔断冷却中（llmpool.Registry.IsOpen=false）。
//
// 全部失效时返回 (0, true)：一个任务也不跑，排队等 LLM 恢复——而不是退回旧的静态上限
// 让失败配置继续吃请求。ok=false 仅表示无法判定（如 PG 不可用），此时调用方回落静态值。
func (s *Server) liveLLMCapacity() (int, bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, false
	}
	s.liveCap.mu.Lock()
	defer s.liveCap.mu.Unlock()
	if !s.liveCap.at.IsZero() && time.Since(s.liveCap.at) < liveCapCacheTTL {
		return s.liveCap.val, s.liveCap.ok
	}
	s.liveCap.at = time.Now()

	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		// 读不到就交回调用方回落静态上限：宁可少跑，也不要因为一次抖动把全场停掉。
		s.liveCap.ok = false
		return 0, false
	}
	live := 0
	for _, p := range profs {
		if s.llmHealth != nil && s.llmHealth.IsOpen(p.ID) {
			continue // 熔断冷却中：这段时间不作为容量
		}
		if _, _, ok := s.providerForProfile(p.ID); !ok {
			continue // profile 配置本身不可用
		}
		live++
	}
	s.liveCap.val = live * tasksPerLiveLLM
	s.liveCap.ok = true
	return s.liveCap.val, true
}

// liveLLMStats 给设置页/诊断用：存活数、总容量、以及当前上限的来源。
func (s *Server) liveLLMStats() map[string]any {
	capN, ok := s.liveLLMCapacity()
	out := map[string]any{
		"tasks_per_llm": tasksPerLiveLLM,
		"capacity":      capN,
		"dynamic":       ok,
	}
	if s.m != nil && s.m.pg != nil {
		if profs, err := s.m.pg.PoolProfiles(); err == nil {
			live := 0
			down := make([]string, 0, len(profs))
			for _, p := range profs {
				if s.llmHealth != nil && s.llmHealth.IsOpen(p.ID) {
					down = append(down, p.Name)
					continue
				}
				live++
			}
			out["live_llms"] = live
			out["pool_size"] = len(profs)
			out["cooling"] = down
		}
	}
	return out
}
