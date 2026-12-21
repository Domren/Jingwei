package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/llmpool"
)

// 动态 LLM 池（全局配置，不设默认、不写死顺位）：
//   - 每一次调用都按当前质量分重新排序（成功率 / 延迟 / 主动探测 / 熔断状态）；
//   - 未显式绑定 LLM 的渗透任务自动从池里取当前最优配置，失败自动换下一个；
//   - 质量分来自常开计量表 llm_usage 的滚动窗口 + 后台主动探测 + 熔断状态，
//     全部按 profile 运行时计算，没有任何固定配置名或固定优先级。
//
// 设置（settings 表，全局生效，运行时读取）：
//
//	llm_pool_auto_probe          默认 true   主动探测质量
//	llm_pool_probe_interval_sec  默认 120    探测周期（15..3600 秒）
//	llm_pool_auto_assign         默认 true   未绑定的任务自动分配池内最优 LLM
//	llm_pool_quality_window_min  默认 60     真实调用质量统计窗口（5..1440 分钟）
const (
	settingLLMPoolAutoProbe        = "llm_pool_auto_probe"
	settingLLMPoolProbeIntervalSec = "llm_pool_probe_interval_sec"
	settingLLMPoolAutoAssign       = "llm_pool_auto_assign"
	settingLLMPoolQualityWindowMin = "llm_pool_quality_window_min"

	defaultProbeIntervalSec = 120
	defaultQualityWindowMin = 60
	maxQualityScore         = 1000
	probeTimeout            = 25 * time.Second
	probeConcurrency        = 4
	// qualitySnapshotTTL 是质量快照的最小刷新间隔：状态接口被前端轮询时复用
	// 后台循环刚算好的快照，而不是每次请求都重扫 llm_usage。
	qualitySnapshotTTL = 5 * time.Second
	// qualityRefreshTick 是后台刷新真实调用质量统计的节拍。
	qualityRefreshTick = 10 * time.Second
	// poolConfigTTL 是全局池设置的缓存时长。设置保存时主动失效，
	// 所以 TTL 只影响「没人改设置时的读放大」，不影响生效速度。
	poolConfigTTL = 2 * time.Second
)

// llmPoolConfig 是每次读取时从 settings 解析出来的全局池配置。
type llmPoolConfig struct {
	AutoProbe  bool
	ProbeEvery time.Duration
	AutoAssign bool
	Window     time.Duration
}

func clampInt(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// llmPoolConfig 返回全局池设置的解析结果，带短 TTL 缓存。
//
// 设置存在 settings 表里，读一次要打 3 次 DB，而判定点（是否自动分配、
// 探测周期）在每次调用路径上——所以缓存 2 秒。设置保存时会主动 invalidate，
// 因此运营侧的调整是**立即生效**的，不受 TTL 影响。
func (s *Server) llmPoolConfig() llmPoolConfig {
	if s == nil || s.m == nil || s.m.pg == nil {
		return defaultLLMPoolConfig()
	}
	s.poolCfgMu.Lock()
	if s.poolCfgOK && time.Since(s.poolCfgAt) < poolConfigTTL {
		cfg := s.poolCfg
		s.poolCfgMu.Unlock()
		return cfg
	}
	s.poolCfgMu.Unlock()

	cfg := s.readLLMPoolConfig()
	s.poolCfgMu.Lock()
	s.poolCfg, s.poolCfgAt, s.poolCfgOK = cfg, time.Now(), true
	s.poolCfgMu.Unlock()
	return cfg
}

// invalidateLLMPoolConfig 让下一次 llmPoolConfig() 立即重新读库。
// 设置保存、池开关翻转后调用，保证「改了立刻生效」。
func (s *Server) invalidateLLMPoolConfig() {
	if s == nil {
		return
	}
	s.poolCfgMu.Lock()
	s.poolCfgOK = false
	s.poolCfgMu.Unlock()
}

// defaultLLMPoolConfig 是没有数据库时的兜底配置：全部自动。
func defaultLLMPoolConfig() llmPoolConfig {
	return llmPoolConfig{
		AutoProbe:  true,
		AutoAssign: true,
		ProbeEvery: defaultProbeIntervalSec * time.Second,
		Window:     defaultQualityWindowMin * time.Minute,
	}
}

// readLLMPoolConfig 直接读库解析池设置（不走缓存）。
func (s *Server) readLLMPoolConfig() llmPoolConfig {
	pg := s.m.pg
	cfg := defaultLLMPoolConfig()
	if pg == nil {
		return cfg
	}
	cfg.AutoProbe = pg.GetBool(settingLLMPoolAutoProbe, true)
	cfg.AutoAssign = pg.GetBool(settingLLMPoolAutoAssign, true)
	if v, _, _ := pg.GetSetting(settingLLMPoolProbeIntervalSec); v != "" {
		var n int
		_, _ = fmt.Sscanf(v, "%d", &n)
		cfg.ProbeEvery = time.Duration(clampInt(n, 15, 3600, defaultProbeIntervalSec)) * time.Second
	}
	if v, _, _ := pg.GetSetting(settingLLMPoolQualityWindowMin); v != "" {
		var n int
		_, _ = fmt.Sscanf(v, "%d", &n)
		cfg.Window = time.Duration(clampInt(n, 5, 1440, defaultQualityWindowMin)) * time.Minute
	}
	return cfg
}

// llmQualityRuntime 是进程内质量快照。DB 负责持久化探测结果，真实调用统计
// 每次轮询从 llm_usage 重新聚合，避免任何写死的历史分数。
type llmQualityRuntime struct {
	mu     sync.RWMutex
	probes map[int64]db.PoolQuality
	usage  map[string]db.ProfileUsageQuality
	scores map[int64]int
	// eligible 记录池内可用配置（有 key 且未被排除），供状态接口与排序使用。
	eligible map[int64]bool
	// profileNames 记录 id→name，供 usage 按名字匹配。
	names map[int64]string
	last  time.Time
}

func (s *Server) llmQualityScore(id int64) int {
	q := s.llmQual
	if q == nil {
		return maxQualityScore / 2
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if !q.eligible[id] {
		return 0
	}
	if v, ok := q.scores[id]; ok {
		return v
	}
	return maxQualityScore / 2
}

// refreshLLMQualityIfStale 复用后台循环刚算好的快照，只在超过 TTL 时重算。
// 状态接口被前端轮询时走这里，避免每次请求都重扫 llm_usage。
func (s *Server) refreshLLMQualityIfStale() {
	q := s.llmQual
	if q != nil {
		q.mu.RLock()
		fresh := !q.last.IsZero() && time.Since(q.last) < qualitySnapshotTTL
		q.mu.RUnlock()
		if fresh {
			return
		}
	}
	s.refreshLLMQuality()
}

// refreshLLMQuality 重新计算全部池内配置的质量分。
func (s *Server) refreshLLMQuality() {
	if s.m == nil || s.m.pg == nil || s.llmQual == nil {
		return
	}
	cfg := s.llmPoolConfig()
	profiles, err := s.m.pg.PoolProfiles()
	if err != nil {
		return
	}
	probes, err := s.m.pg.LoadPoolQuality()
	if err != nil {
		probes = map[int64]db.PoolQuality{}
	}
	usage, err := s.m.pg.UsageByProfileWindow(cfg.Window)
	if err != nil {
		usage = map[string]db.ProfileUsageQuality{}
	}
	health := s.llmHealth.Snapshot()

	q := s.llmQual
	q.mu.Lock()
	defer q.mu.Unlock()
	q.probes, q.usage, q.last = probes, usage, time.Now()
	q.names = map[int64]string{}
	q.scores = map[int64]int{}
	q.eligible = map[int64]bool{}
	for _, p := range profiles {
		if p == nil {
			continue
		}
		q.names[p.ID] = p.Name
		// eligible 必须反映「真的能用」：密钥解封失败(openProfileKey 会把 APIKey 置空)
		// 或被排除出池的配置拿 0 分、且不进池，不能因为库里有密文就算可用。
		q.eligible[p.ID] = strings.TrimSpace(p.APIKey) != "" && !p.PoolExclude
		q.scores[p.ID] = llmQualityScoreOf(p, probes[p.ID], usage[p.Name], health[p.ID])
	}
}

// llmQualityScoreOf 把三类信号合成 0..1000 的质量分：
//   - 真实调用：成功率 55% + 延迟 30% + 样本量 15%
//   - 主动探测：成功率与延迟（无真实调用时权重更高）
//   - 熔断/连续失败：直接扣分；冷却中的配置分数归零（同时会被池跳过）
//
// 没有任何 profile 名字或 ID 被特殊对待。
func llmQualityScoreOf(p *db.LLMProfile, probe db.PoolQuality, real db.ProfileUsageQuality, st llmpool.State) int {
	if p == nil || strings.TrimSpace(p.APIKey) == "" || p.PoolExclude {
		return 0
	}
	latencyFactor := func(ms int) float64 {
		if ms <= 0 {
			return 1
		}
		v := 1 - float64(ms)/15000.0
		if v < 0 {
			return 0
		}
		if v > 1 {
			return 1
		}
		return v
	}
	score := 500.0
	realWeight := 0.0
	if real.Calls > 0 {
		okRate := float64(real.OK) / float64(real.Calls)
		volume := float64(real.Calls) / 20.0
		if volume > 1 {
			volume = 1
		}
		realScore := 0.55*okRate + 0.30*latencyFactor(real.AvgLatencyMS) + 0.15*volume
		score = 200 + 800*realScore
		realWeight = 0.75
	}
	if probe.ProbedAt != nil {
		probeScore := 0.0
		if probe.ProbeOK {
			probeScore = latencyFactor(probe.ProbeLatencyMS)
			if probeScore < 0.2 {
				probeScore = 0.2
			}
		}
		probeTotal := 200 + 800*probeScore
		score = score*(1-realWeight) + probeTotal*realWeight
		if real.Calls == 0 {
			score = probeTotal
		}
	}
	if probe.ProbeOK {
		score += 20
	} else if probe.ProbedAt != nil {
		score -= 180
	}
	// 熔断状态：连续失败 / 累计熔断都会扣分；冷却中直接归零（池本身也会跳过）。
	score -= float64(min(200, st.Fails*60))
	score -= float64(min(120, st.Trips*20))
	if st.Open() {
		score = 0
	}
	if score < 0 {
		score = 0
	}
	if score > maxQualityScore {
		score = maxQualityScore
	}
	return int(score)
}

// bestPoolProfile 返回当前质量最高的「真的能用」的池内配置。
//
// 两个前提同时满足才返回非 nil：
//   - 动态池总开关打开（llm_pool_enabled）；
//   - 自动分配打开（llm_pool_auto_assign）。关掉它意味着未绑定的任务/对话不再
//     从池里自动取 LLM，只剩显式绑定与环境变量配置——因为已经没有全局默认了。
//
// 密钥解封失败或被排除出池的配置一律跳过：它们在库里仍有密文，但发不出请求。
func (s *Server) bestPoolProfile() *db.LLMProfile {
	if !s.autoAssignEnabled() {
		return nil
	}
	profiles, err := s.m.pg.PoolProfiles()
	if err != nil || len(profiles) == 0 {
		return nil
	}
	usable := make([]*db.LLMProfile, 0, len(profiles))
	for _, p := range profiles {
		if p == nil || strings.TrimSpace(p.APIKey) == "" || p.PoolExclude {
			continue
		}
		usable = append(usable, p)
	}
	if len(usable) == 0 {
		return nil
	}
	sort.SliceStable(usable, func(i, j int) bool {
		si, sj := s.llmQualityScore(usable[i].ID), s.llmQualityScore(usable[j].ID)
		if si != sj {
			return si > sj
		}
		return usable[i].ID < usable[j].ID
	})
	return usable[0]
}

// autoAssignEnabled 是「未绑定的任务/对话是否自动从池里取 LLM」的唯一判定点。
//
// 语义（全局设置，两端一致）：
//   - llm_pool_enabled=false：整个动态池关闭，不做任何自动分配；
//   - llm_pool_auto_assign=false：保留探测与排序，但未绑定的任务不再自动取模型，
//     只用显式绑定（Agent 绑定 / 任务链 / 对话选定）。因为池里**不设全局默认**，
//     关掉自动分配后没有兜底模型——这是刻意的：宁可明确报错，也不静默用某个模型。
//
// 显式绑定路径不受 auto_assign 影响（见 providerForProfile / poolForBinding）。
func (s *Server) autoAssignEnabled() bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	if !s.m.LLMPoolEnabled() {
		return false
	}
	return s.llmPoolConfig().AutoAssign
}

// startLLMProbeLoop 后台按全局配置周期探测每个池内配置的真实可用性。
// 探测用最小请求（16 token）走独立 provider，不写 llm_usage、不污染质量统计。
//
// 两个时间轴各自独立：
//   - 质量刷新：每 qualityRefreshTick 拉一次真实调用统计（成功率/延迟），
//     所以排序随调用实时变化；刷新带 TTL 复用，前端高频轮询不会压垮 DB。
//   - 主动探测：按 llm_pool_probe_interval_sec 的周期走，**以上一轮探测结束**
//     为起点计算下一轮（间隔可运行时修改，立即生效），且用原子标记保证探测
//     绝不重叠堆积。
//
// 开关语义：llm_pool_enabled=false 或 llm_pool_auto_probe=false 时，
// 探测与动态分配都停止，绝不产生任何上游请求。
func (s *Server) startLLMProbeLoop(ctx context.Context) {
	// 轨道 1：质量刷新。每 qualityRefreshTick 拉一次真实调用统计（成功率/延迟），
	// 所以排序随调用实时变化；刷新带 TTL 复用，前端高频轮询不会压垮 DB。
	go func() {
		ticker := time.NewTicker(qualityRefreshTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if s.m == nil || s.m.pg == nil {
				continue
			}
			s.refreshLLMQualityIfStale()
		}
	}()

	// 轨道 2：主动探测调度。定时器完全由本 goroutine 持有（不跨 goroutine Reset），
	// 每一轮探测**跑完**才排下一轮，因此永远不会重叠堆积；
	// 探测间隔取自 llm_pool_probe_interval_sec，运行时改设置立即生效。
	go s.runProbeScheduler(ctx, func(ctx context.Context) { s.probeLLMPool(ctx) })
}

// runProbeScheduler drives the active-probe schedule.
//
// Contract (the whole point of this function):
//   - 每一轮探测**跑完**才排下一轮 → 探测永不重叠，慢的一轮只会推迟下一轮；
//   - 间隔 = llm_pool_probe_interval_sec，语义是「上一轮结束 → 下一轮开始」，
//     且每次都重新读设置 → 运行时改周期立即生效；
//   - llm_pool_enabled=false 或 llm_pool_auto_probe=false 时不产生任何上游请求，
//     只保留一个轻量检查节拍（这样开关一打开就能很快跑起来）。
//
// round 是一轮探测的实际执行体，单独抽出来是为了能在测试里替换成可控的假实现。
func (s *Server) runProbeScheduler(ctx context.Context, round func(context.Context)) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if s.m == nil || s.m.pg == nil {
			timer.Reset(qualityRefreshTick)
			continue
		}
		cfg := s.llmPoolConfig()
		if !cfg.AutoProbe || !s.m.LLMPoolEnabled() {
			// 开关关闭：只保持一个轻量的检查节拍，不产生任何上游请求。
			timer.Reset(qualityRefreshTick)
			continue
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			round(ctx)
		}()
		select {
		case <-ctx.Done():
			return
		case <-done:
		}
		// 下一轮从本轮结束开始计时。
		next := s.llmPoolConfig().ProbeEvery
		if next <= 0 {
			next = defaultProbeIntervalSec * time.Second
		}
		timer.Reset(next)
	}
}

// probeLLMPool 主动探测池内每个配置的连通性（最小 16 token 请求）。
//
// 探测用独立 provider：不写 llm_usage、不污染真实调用统计；但**复用该配置的限流器**，
// 否则探测会绕过配额窗口、把真实调用挤进 429。
//
// 探测失败**不**触发熔断（探测本身可能因网络抖动失败），只作为质量信号降分；
// 探测成功则记一次 Pass，自动解除冷却——供应商恢复后无需人工点「恢复」。
func (s *Server) probeLLMPool(ctx context.Context) {
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return
	}
	profiles, err := s.m.pg.PoolProfiles()
	if err != nil || len(profiles) == 0 {
		return
	}
	sem := make(chan struct{}, probeConcurrency)
	var wg sync.WaitGroup
	for _, p := range profiles {
		if p == nil {
			continue
		}
		wg.Add(1)
		go func(p *db.LLMProfile) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s.probeOneProfile(ctx, p)
		}(p)
	}
	wg.Wait()
	// 只刷新质量快照。不 invalidate provider/agent 缓存：质量分由 scorer 在每次调用
	// 时实时读取，探测结果不需要重建任何 agent；每轮清缓存会打断正在运行的任务。
	s.refreshLLMQuality()
}

// probeOneProfile 探测单个配置并落库结果。任何失败都写一条记录，让 UI 能看到原因，
// 而不是静默跳过（密钥解封失败、配置无效、端点不可达都会在这里留痕）。
func (s *Server) probeOneProfile(ctx context.Context, p *db.LLMProfile) {
	if p == nil {
		return
	}
	save := func(ok bool, lat int, errText string) {
		if len(errText) > 300 {
			errText = errText[:300]
		}
		now := time.Now()
		q := db.PoolQuality{ProfileID: p.ID, ProbeOK: ok, ProbeLatencyMS: lat, ProbeError: errText, ProbedAt: &now}
		if e := s.m.pg.SavePoolQuality(q); e != nil {
			log.Printf("[llm-pool] 保存探测结果失败 profile=%d: %v", p.ID, e)
		}
		if ok && s.llmHealth != nil {
			s.llmHealth.Pass(p.ID)
		}
	}

	pcfg, cfgOK := s.loadProfileConfig(p.ID)
	if !cfgOK {
		// 密钥解封失败/未填 key：写一条明确的失败记录，UI 才看得到「为什么没分」。
		save(false, 0, "配置不可用：API Key 未填写或解封失败（平台签名密钥更换后需重新登记）")
		return
	}
	pcfg.Retry.ConnectAttempts = -1 // 探测不做多次重试，避免拖长周期
	pcfg.Retry.EmptyAttempts = -1
	pcfg.Retry.StreamAttempts = -1
	prov, err := pcfg.NewProviderWithLimiter(s.requestLimiterForProfile(p.ID))
	if err != nil {
		save(false, 0, "构建 provider 失败："+err.Error())
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	start := time.Now()
	_, _, _, perr := prov.Complete(probeCtx, llm.CompletionRequest{
		System:    []string{"你是连通性探测。只输出 OK。"},
		Messages:  []llm.Message{llm.UserText("ping")},
		MaxTokens: 16,
		Thinking:  "disabled",
	})
	lat := int(time.Since(start).Milliseconds())
	if perr != nil {
		save(false, lat, perr.Error())
		return
	}
	save(true, lat, "")
}
