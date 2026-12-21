package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 并发口径：每个「存活」的 LLM 配置供 N 个任务同时跑。
//
// 默认 N=1（2026-12-16 口径）；2026-12-18 起改为可配置：
//   - tasks_per_llm      全局默认（1..16）
//   - llm_task_capacity  按配置覆盖，JSON 形如 {"12":4,"14":4}（1..16）
//
// 容量 = Σ(每个存活配置的容量)。DSH 这类高配额通道可以单独给 4，
// 其余中转站仍按 1 算，总上限随之抬高。
const (
	defaultTasksPerLiveLLM = 1
	maxTasksPerLiveLLM     = 16
	settingTasksPerLLM     = "tasks_per_llm"
	settingLLMTaskCapacity = "llm_task_capacity"
)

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

// tasksPerLLMDefault 读全局默认「每 LLM 任务数」，越界值一律收敛到 1..16。
func (s *Server) tasksPerLLMDefault() int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return defaultTasksPerLiveLLM
	}
	if v, ok, _ := s.m.pg.GetSetting(settingTasksPerLLM); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			if n > maxTasksPerLiveLLM {
				n = maxTasksPerLiveLLM
			}
			return n
		}
	}
	return defaultTasksPerLiveLLM
}

// profileTaskCapacities 读按配置覆盖的容量表。解析失败按空表处理：
// 容量口径坏掉时退回默认，而不是让整个调度停摆。
func (s *Server) profileTaskCapacities() map[int64]int {
	out := map[int64]int{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	raw, ok, _ := s.m.pg.GetSetting(settingLLMTaskCapacity)
	if !ok || strings.TrimSpace(raw) == "" {
		return out
	}
	var parsed map[string]int
	if json.Unmarshal([]byte(raw), &parsed) != nil {
		return out
	}
	for k, v := range parsed {
		id, err := strconv.ParseInt(strings.TrimSpace(k), 10, 64)
		if err != nil || id <= 0 || v < 1 {
			continue
		}
		if v > maxTasksPerLiveLLM {
			v = maxTasksPerLiveLLM
		}
		out[id] = v
	}
	return out
}

// profileCapacity 给出某个配置此刻供几个任务：覆盖表优先，否则用全局默认。
func profileCapacity(id int64, overrides map[int64]int, def int) int {
	if n, ok := overrides[id]; ok && n >= 1 {
		return n
	}
	return def
}

// liveLLMCapacity 返回当前应允许同时运行的任务数 = Σ(每个存活配置的容量)。
//
// 「存活」的定义（三者同时满足）：
//  1. 在动态池内：有 api_key，且未被 pool_exclude 排除（is_default 不参与判定——
//     池里没有默认配置这回事）；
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
	def := s.tasksPerLLMDefault()
	overrides := s.profileTaskCapacities()
	total := 0
	for _, p := range profs {
		if s.llmHealth != nil && s.llmHealth.IsOpen(p.ID) {
			continue // 熔断冷却中：这段时间不作为容量
		}
		if _, _, ok := s.providerForProfile(p.ID); !ok {
			continue // profile 配置本身不可用
		}
		total += profileCapacity(p.ID, overrides, def)
	}
	s.liveCap.val = total
	s.liveCap.ok = true
	return s.liveCap.val, true
}

// liveLLMStats 给设置页/诊断用：存活数、总容量、各配置容量、以及当前上限的来源。
func (s *Server) liveLLMStats() map[string]any {
	capN, ok := s.liveLLMCapacity()
	def := s.tasksPerLLMDefault()
	out := map[string]any{
		"tasks_per_llm": def,
		"capacity":      capN,
		"dynamic":       ok,
	}
	if s.m != nil && s.m.pg != nil {
		overrides := s.profileTaskCapacities()
		if profs, err := s.m.pg.PoolProfiles(); err == nil {
			live := 0
			down := make([]string, 0, len(profs))
			byProfile := make(map[string]any, len(profs))
			for _, p := range profs {
				byProfile[strconv.FormatInt(p.ID, 10)] = map[string]any{
					"name":     p.Name,
					"capacity": profileCapacity(p.ID, overrides, def),
				}
				if s.llmHealth != nil && s.llmHealth.IsOpen(p.ID) {
					down = append(down, p.Name)
					continue
				}
				live++
			}
			out["live_llms"] = live
			out["pool_size"] = len(profs)
			out["cooling"] = down
			out["capacity_by_profile"] = byProfile
		}
	}
	return out
}
