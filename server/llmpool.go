package server

import (
	"log"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Domren/jingwei/agent"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/llmpool"
)

// LLM 轮询(故障转移)的服务端接线。设计见 docs/LLM轮询设计.md：
//   - 全局路径(agent 未绑定、任务未 pin)走动态池：不设默认配置，每次调用按
//     实时质量分重新排序，失败自动换下一个；
//   - 绑定/pin 的路径默认独占该配置,失败即失败(可由 llm_pool_bind_fallback 打开兜底);
//   - 池成员 = 所有有 key 且未 pool_exclude 的配置，is_default 不参与任何判定；
//   - 熔断状态进程级共享(s.llmHealth),重建 pool 不清空。

// newLLMHealthRegistry builds the process-wide circuit-breaker registry, mirroring
// state into PG so a cooling-off window survives a restart. Writes are async and
// best-effort — the in-memory copy is authoritative.
func newLLMHealthRegistry(pg *db.DB) *llmpool.Registry {
	if pg == nil {
		return llmpool.NewRegistry(nil, nil)
	}
	persist := func(id int64, st llmpool.State) {
		h := db.LLMHealth{ProfileID: id, Fails: st.Fails, Trips: st.Trips, LastError: st.LastError}
		if !st.OpenUntil.IsZero() {
			t := st.OpenUntil
			h.OpenUntil = &t
		}
		go func() {
			if err := pg.SaveLLMHealth(h); err != nil {
				log.Printf("[llmpool] 熔断状态落库失败: %v", err)
			}
		}()
	}
	forget := func(id int64) {
		go func() { _ = pg.ClearLLMHealth(id) }()
	}
	reg := llmpool.NewRegistry(persist, forget)
	// Restore only windows that haven't expired (LoadLLMHealth filters), so a
	// profile that finished cooling while we were down comes back healthy.
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] 恢复熔断状态: 配置 #%d 冷却至 %s", h.ProfileID, st.OpenUntil.Format(time.RFC3339))
		}
	}
	return reg
}

// poolMember builds one chain member from a profile, reusing the per-profile
// provider cache so every agent pointing at the same profile shares one provider
// (hence one rate limiter). Returns nil when the profile can't be built.
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	prov, cfg, ok := s.providerForProfile(p.ID)
	if !ok {
		return nil
	}
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format,
		Priority: p.Priority, Active: p.IsDefault, Rank: rank,
		WindowTokens: cfg.CompactionWindow(), Prov: prov,
	}
}

// poolChain builds the dynamic LLM pool from the DB.
//
// headID > 0 means an explicitly bound profile (bound-fallback path): it stays
// first and the rest follow by live quality. headID == 0 is the GLOBAL path used
// by every unbound task: NO default profile, NO fixed priority — every call is
// re-ranked by llmQualityScore (real success rate / latency / probes / breaker),
// with equal scores rotated so no single profile monopolizes calls.
//
// The GLOBAL path also honours llm_pool_auto_assign: when auto-assign is off,
// unbound tasks must NOT be handed a model automatically (the pool deliberately
// has no global default), so no chain is built at all.
//
// Returns nil when there is no usable member; callers then use the bare provider.
func (s *Server) poolChain(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return nil
	}
	if headID == 0 && !s.autoAssignEnabled() {
		// 全局路径：auto_assign 关闭 → 不自动分配，不建池。
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		log.Printf("[llmpool] 读取轮询链失败: %v", err)
		return nil
	}
	members := make([]*llmpool.Member, 0, len(profs))
	if headID > 0 {
		var head *db.LLMProfile
		for _, p := range profs {
			if p.ID == headID {
				head = p
				break
			}
		}
		if head == nil {
			if p, err := s.m.pg.ProfileByID(headID); err == nil && p != nil {
				head = p
			}
		}
		if head != nil {
			members = append(members, &llmpool.Member{
				ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
				Priority: head.Priority, Active: head.IsDefault, Rank: llmpool.RankActive,
				WindowTokens: headCfg.CompactionWindow(), Prov: headProv,
			})
		}
	}
	for _, p := range profs {
		if p.ID == headID {
			continue
		}
		if m := s.poolMember(p, s.llmQualityScore(p.ID)); m != nil {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		return nil
	}
	pool := llmpool.New(members, s.llmHealth)
	if headID == 0 {
		// Global path: re-rank by live quality on EVERY call.
		pool.SetScorer(s.llmQualityScore)
	}
	return pool
}

// poolForGlobal wraps the global (unbound) provider in the dynamic failover
// chain. Returns prov unchanged when the pool is off, auto-assign is off, or
// there's nothing to fall back to.
//
// 命名沿用旧的 poolForActive，但语义已经变了：全局路径**没有**激活/默认配置，
// 链序完全由实时质量分决定（见 poolChain 的 headID==0 分支）。
func (s *Server) poolForGlobal(activeID int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := make([]string, 0, len(pool.Members()))
	for _, m := range pool.Members() {
		names = append(names, m.Name+"/"+m.Model)
	}
	log.Printf("[llmpool] LLM 轮询已启用，链路(%d): %v", len(names), names)
	return pool
}

// poolForBinding wraps a BOUND profile's provider so it falls back to the chain.
// Only active when both the failover master switch and the bound-fallback switch
// are on; otherwise a bound profile stays exclusive (fails hard), which is the
// default and the documented precedence.
func (s *Server) poolForBinding(id int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	if s.m == nil || !s.m.LLMPoolEnabled() || !s.m.LLMPoolBindFallback() {
		return prov
	}
	if pool := s.poolChain(id, prov, cfg); pool != nil {
		return pool
	}
	return prov
}

// LLMPoolMemberStatus is one chain entry as shown in the UI.
type LLMPoolMemberStatus struct {
	ProfileID string `json:"profile_id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Format    string `json:"format"`
	Priority  int    `json:"priority"`
	Active    bool   `json:"active"`   // is the globally-activated profile
	Excluded  bool   `json:"excluded"` // pool_exclude — not a failover target
	// Health: state is "ok" | "degraded" (failing but not tripped) | "tripped".
	State        string `json:"state"`
	Fails        int    `json:"fails"`
	Trips        int    `json:"trips"`
	CooldownSecs int    `json:"cooldown_secs"` // remaining cooling-off seconds; 0 = none
	LastError    string `json:"last_error,omitempty"`
	LastAt       string `json:"last_at,omitempty"`

	// 动态质量：分数越高越先被选中；真实调用与主动探测都参与。
	Score          int    `json:"score"`
	ProbeOK        bool   `json:"probe_ok"`
	ProbeLatencyMS int    `json:"probe_latency_ms"`
	ProbeAt        string `json:"probe_at,omitempty"`
	ProbeError     string `json:"probe_error,omitempty"`
	Calls          int    `json:"calls"`
	OK             int    `json:"ok"`
	AvgLatencyMS   int    `json:"avg_latency_ms"`
}

// llmPoolStatus reports the whole picture for the LLM page: whether failover is
// on, the resolved chain order, and each profile's breaker state. Excluded
// profiles are listed too (flagged), so the user can see why one isn't in line.
func (s *Server) llmPoolStatus() map[string]any {
	cfg := s.llmPoolConfig()
	out := map[string]any{
		"enabled":            false,
		"bind_fallback":      false,
		"auto_probe":         cfg.AutoProbe,
		"auto_assign":        cfg.AutoAssign,
		"probe_interval_sec": int(cfg.ProbeEvery / time.Second),
		"quality_window_min": int(cfg.Window / time.Minute),
		"chain":              []LLMPoolMemberStatus{},
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"] = s.m.LLMPoolEnabled()
	out["bind_fallback"] = s.m.LLMPoolBindFallback()

	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	s.refreshLLMQuality()
	health := s.llmHealth.Snapshot()
	q := s.llmQual
	q.mu.RLock()
	probes, usage := q.probes, q.usage
	q.mu.RUnlock()
	now := time.Now()
	// 动态顺序：质量分从高到低；不设默认配置。被排除的仍列在末尾。
	chain := make([]LLMPoolMemberStatus, 0, len(all))
	for _, p := range all {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format,
			Priority: p.Priority, Active: p.IsDefault, Excluded: p.PoolExclude,
			State: "ok", Fails: st.Fails, Trips: st.Trips,
			LastError: st.LastError,
			Score:     s.llmQualityScore(p.ID),
		}
		if pr := probes[p.ID]; pr.ProbedAt != nil {
			m.ProbeOK, m.ProbeLatencyMS, m.ProbeError = pr.ProbeOK, pr.ProbeLatencyMS, pr.ProbeError
			m.ProbeAt = pr.ProbedAt.Format(time.RFC3339)
		}
		if u := usage[p.Name]; u.Calls > 0 {
			m.Calls, m.OK, m.AvgLatencyMS = u.Calls, u.OK, u.AvgLatencyMS
		}
		if st.Open() {
			m.State = "tripped"
			m.CooldownSecs = int(st.OpenUntil.Sub(now).Seconds()) + 1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = st.LastAt.Format(time.RFC3339)
		}
		chain = append(chain, m)
	}
	sortPoolStatus(chain)
	out["chain"] = chain
	return out
}

// sortPoolStatus keeps the UI list in the same order as the live pool:
// highest quality score first, excluded profiles last.
func sortPoolStatus(in []LLMPoolMemberStatus) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && poolLess(in[j], in[j-1]); j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Excluded != b.Excluded {
		return !a.Excluded
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	return a.ProfileID < b.ProfileID
}
