package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/Domren/jingwei/agent"
	"github.com/Domren/jingwei/clock"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/intercept"
	"github.com/Domren/jingwei/internal/tmpstore"
	"github.com/Domren/jingwei/llmpool"
	"github.com/Domren/jingwei/llmrec"
	"github.com/Domren/jingwei/report"
	"github.com/Domren/jingwei/traffic"
)

// BuildVersion is the backend application version, injected from cmd/jingwei at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the Jingwei backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	scheduleMu  sync.Mutex
	m           *Manager
	engine      *Engine
	ctx         context.Context
	scanMgr     *scanManager
	credMgr     *credManager
	subMgr      *subdomainManager
	deepMgr     *deepManager
	resourceMgr *resourceManager
	// tunnels 记着「哪条隧道上现在有几个重任务在跑」，是 F6 并发预算的占用表。
	tunnels *tunnelBudget
	// pocSync 是 nuclei 官方模板库同步的进程内状态（单任务、可轮询）。
	pocSync *pocSyncState
	// cvePoc 是 CVE 情报 / PoC 采集的进程内状态（单任务、可轮询）。
	cvePoc *cvePocState

	skillDir string // root directory for skill subdirectories
	jwtKey   []byte // HS256 signing key loaded from / generated into dataDir/jwt.key
	// jwtKeyPrev/jwtRotatedAt 是签名根密钥轮换的过渡期材料（见 platform_secret）。
	// 过渡期内 openShellSecret 先试新根、再试旧根，避免存量壳因根密钥轮换变砖；
	// 窗口结束后旧根不再参与解封，1.6.0 自检口径原样恢复。
	jwtKeyPrev   []byte
	jwtRotatedAt time.Time
	basicAuth    basicAuthGate

	// apiMux 是 Handler() 造出的 /api 路由表。留着是为了让用例能问「这个路径到底
	// 注册了没有」——直接调 handler 的测试测不到这一层，功能就可能在界面里点了没反应
	// （见 routes_wired_test.go 与进度手册 §5）。
	apiMux *http.ServeMux

	// Admin sessions are JWT + a server-side token version. The version is
	// cached here because it is read on every authenticated request; password
	// changes replace it in the database and the cache atomically enough for the
	// single-process deployment model.
	authVerMu sync.RWMutex
	authVer   string

	// Login throttling and one-shot slider challenges are process-local. A
	// restart resets the counters, but every login attempt still needs a fresh
	// captcha and the password itself remains the gate.
	loginLimiter authLoginLimiter
	captchaRate  authWindowLimiter
	captchaStore sliderChallengeStore

	// Kept separate from loginLimiter so gate brute force cannot lock the
	// operator out of the Jingwei login form (and vice versa).
	basicAuthLimiter authLoginLimiter

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu sync.Mutex

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	llmProf   string // active LLM profile name (for llmrec tagging)

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's策略: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read策略 so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-profile ChatAgent (chat page), keyed by profile id.
	// Built lazily on first use; invalidated when any profile is saved/activated/deleted
	// so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Cleared on profile edits, then repopulated by active reapply.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64
	// Quota histories survive provider/agent cache invalidation. Key 0 belongs
	// to the non-persisted global config; persisted profiles use their DB IDs.
	requestLimiters map[int64]*agent.RequestLimiter

	// llmHealth is the process-wide circuit-breaker state for LLM failover (轮询).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	llmHealth *llmpool.Registry

	// llmQual 是动态 LLM 池的质量快照：真实调用统计 + 主动探测 + 熔断状态。
	// 每次调用按当前分数重排池内配置，不设默认、不写死顺序。
	llmQual *llmQualityRuntime

	// poolCfg 缓存全局池设置的解析结果（auto_probe / auto_assign / 周期 / 窗口）。
	// 这些设置改动不频繁，但判定点在每次调用路径上，用短 TTL 缓存避免把
	// 「每次调用查 3 次 DB」变成常态开销；设置保存时主动失效，立即生效。
	poolCfgMu sync.Mutex
	poolCfg   llmPoolConfig
	poolCfgAt time.Time
	poolCfgOK bool

	// liveCap 缓存「存活 LLM × 1」的并发口径，避免每次准入都查库遍历配置。
	liveCap liveCapCache

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake chan struct{}
	archiveWG   sync.WaitGroup
	side        *sideQuestionState
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	conversationID int64 // pre-created manual finding review; never coalesced

	agentKey  string
	title     string
	message   string // 事件正文(触发语 + 工具/入参/返回等);不含任务描述/目标头
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // 任务描述(任务级,同任务相同);合并时只渲染一次
	taskGoal  string // 任务目标(任务级,同任务相同);合并时只渲染一次
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string) *Server {
	key, err := loadOrCreateJWTKey(m.pg, keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	// The same root seals the credential ledger and the model API keys at rest.
	// Installing it on the database handle is what lets every reader see plaintext
	// without each call site remembering to unseal — a missed one would dial SSH
	// with ciphertext or send a garbage Authorization header to a provider.
	// If a root rotation is in progress, load the previous root too: new values
	// seal with `key`, stored values from before the rotation still open via the
	// prev key until the transition window ends.
	_, prev, rotatedAt, found, keyErr := m.pg.PlatformJWTKeys()
	prevKey := []byte{}
	if keyErr == nil && found && db.SealTransitionActive(rotatedAt, time.Now()) {
		prevKey = []byte(prev)
	}
	m.pg.UseSealKeys(key, prevKey, rotatedAt)
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, jwtKey: key,
		pocSync:    &pocSyncState{},
		cvePoc:     &cvePocState{},
		jwtKeyPrev: prevKey, jwtRotatedAt: rotatedAt, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, llmHealth: newLLMHealthRegistry(m.pg),
		llmQual:    &llmQualityRuntime{probes: map[int64]db.PoolQuality{}, usage: map[string]db.ProfileUsageQuality{}, scores: map[int64]int{}, eligible: map[int64]bool{}, names: map[int64]string{}},
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1),
		tunnels: newTunnelBudget()}
	s.resourceMgr = newResourceManager(s)
	// 并发口径：一个存活 LLM 供一个任务。LLM 失效 → 槽位减少、任务排队；
	// 恢复 → 槽位回来，调度器下一 tick（5s）按 FIFO 补位。
	m.SetDynamicConcurrencyLimit(s.liveLLMCapacity)
	s.initSideQuestions()
	if m.pg != nil {
		if err := s.basicAuth.load(m.pg); err != nil {
			log.Fatalf("[auth] load HTTP Basic Auth: %v", err)
		}
		// Generate the revocable token version at startup, not on the first
		// authenticated request: an upgrade from 1.3.0 must invalidate legacy
		// seven-day tokens immediately.
		if _, err := s.ensureAuthTokenVersion(); err != nil {
			log.Printf("[auth] 初始化会话版本失败（认证请求将返回 503）: %v", err)
		}
	}
	// 熔断阈值/冷却是失败路径上的热参数，启动时把全局重试策略推给 Registry 一次；
	// 之后每次保存策略再推一次（saveLLMRetryPolicy）。
	s.applyRetryPolicy()
	// Fingerprint platform secrets (JWT key, PG DSN, LLM keys, web-search keys,
	// java-chains credentials) for the deterministic tool-egress guard.
	s.refreshGuardSecrets()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// R21 缺口③：轮记录要能回答「是哪个端点废的这一轮」。model/profile 名在
	// server 层才知道（任务链、agent 绑定、全局配置三种来源），Engine 只负责记账。
	s.engine.SetLLMTargetResolver(s.taskLLMTarget)
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// Wire DB-stored prompt templates into the agents (新版方案 §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.PromptOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		}
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.WrapupOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		}
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.WrapupMaxTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		}
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.WrapupTaskTimeoutOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		}
		agent.WrapupTaskTimeoutTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		}
		wireAgentAugment(m.pg, s.skillDir, s.hostTools) // 可见 skills/MCP + 流量/编排 host 工具装配进 agent 工具集
		domainReg := buildDomainReg(m.Assets())
		wireTools(m.pg, domainReg) // 内置工具表：按 agent 过滤 + 覆盖描述/schema + 注入默认值
		seedPrompts(m.pg)          // 内置 agent 默认提示词正文播种进 agent_prompts(仅空时)
		s.seedOrchestrationTools() // P2 跨任务编排工具 seed 进 tools 表(可按 agent 绑定)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		go s.evidenceStore().RunGC(s.ctx)
		s.seedPythonInterpreter() // 自定义脚本工具:开机检测 python 解释器入库(仅空时)
		// 漏洞 IM 推送投递引擎。与 Scheduler 并列但独立：推送的实时性要求(3s)
		// 与触发器的业务节奏不同，且两者失败互不牵连——推送卡住不该影响 agent 触发。
		go newNotifier(s).Run(s.ctx)
		seedJavaChainsMCP(m.pg) // JAVA_CHAINS_MCP_TOKEN 存在时注册 java-chains MCP
		// Fill the tool cache for any enabled MCP that has none yet (notably the
		// seeded browser MCP on first run). Async so it never blocks startup.
		go s.discoverEmptyMCPsOnStartup()
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	s.restoreTaskRuntimes()
	// 动态 LLM 池：首轮质量快照 + 周期探测。所有任务按当前质量自动分配，
	// 不依赖任何「激活/默认」配置。
	if m.pg != nil {
		s.refreshLLMQuality()
		s.startLLMProbeLoop(ctx)
	}
	if m.pg != nil {
		// 反弹 shell 监听器配置在库里，重启后要重新 bind——目标端的载荷带重试
		// 循环，监听一恢复就会自动回连。
		s.restoreReverseShellListeners(m.pg)
	}
	go s.reconcileConcurrency()
	go s.startTaskStatusReconciler(s.ctx)
	s.startTaskArchiveWorker()
	if m.pg != nil {
		s.seedCredentialProcessor()
		go s.runCredentialProcessor()
		s.scanMgr = newScanManager(s)
		s.scanMgr.start(ctx)
		s.credMgr = newCredManager(s)
		s.credMgr.start(ctx)
		s.subMgr = newSubdomainManager(s)
		s.subMgr.start(ctx)
		s.deepMgr = newDeepManager(s)
		s.deepMgr.start(ctx)
		s.resourceMgr.start(ctx)
		go s.runIntranetHeartbeat(ctx)
		go s.runIntranetArtifactExpiry(ctx)
		go s.runCVEPoCDaily(ctx)
		go s.runTrafficPrune(ctx) // 流量保留：证据流量保活，其余超期清理
	}
	s.wireInterceptReviewer() // LLM 兜底审批:未命中拦截规则的命令交给模型判定
	return s
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, _ := t.Store.ResetRunningIntents(); n > 0 {
			log.Printf("[engine] task %s 重置 %d 个残留 running 意图为 open", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		// 任务级超时:为每个未终态、带 timeout 的任务起 deadline 协调器,独立于 planner/worker
		// loop——非活跃任务重启后也能在到点后被收尾(deadline 已过则立即走收尾时序)。
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
			s.engine.startBudgetCoordinator(s.ctx, t) // R19 序 4：预算任务重启后也要能被收尾
		}
	}
	go newScheduler(s).Run(s.ctx)
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		// 暂停的任务不重启：此前漏了 Paused 判断，重启后把用户暂停的任务一并 Run，
		// 随后 startTaskEngine 把 status 覆盖成 running，留下「running + paused」的矛盾行。
		if !lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) {
			s.engine.Run(s.ctx, t)
		}
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

// loadLLMConfig reads the best LLM profile from the dynamic pool. There is no
// global default: the pool is ranked by live quality and the top member supplies
// the config used for chat/window settings; every actual call is routed through
// the dynamic pool and may pick a different member.
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p := s.bestPoolProfile()
	if p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

// saveLLMConfig persists the LLM config as the active "default" profile in PG.
func (s *Server) saveLLMConfig(cfg agent.Config) error {
	// cfg.Provider() already returns one of the three valid format strings
	// (anthropic / openai / openai-responses), matching the DB CHECK constraint.
	format := cfg.Provider()
	var id int64
	// 这个 legacy 端点的请求体不含轮询/收发/输出上限参数,故把库里已存的值原样带回 —
	// 否则每次保存都会把 profile 的 priority、pool_exclude、streaming 以及输出上限
	// (max_tokens / max_tokens_field)悄悄重置成零值。
	var priority int
	var poolExclude bool
	streaming := true // 旧库/新建默认流式
	var maxTokens int
	var maxTokensField string
	var sessionHeaderKey string
	var retry db.RetryOverride
	if profs, _ := s.m.pg.ListProfiles(); profs != nil {
		for _, p := range profs {
			if p.Name == "default" {
				id, priority, poolExclude, streaming = p.ID, p.Priority, p.PoolExclude, p.Streaming
				maxTokens, maxTokensField = p.MaxTokens, p.MaxTokensField
				sessionHeaderKey = p.SessionHeaderKey
				retry = p.Retry
				break
			}
		}
	}
	_, err := s.m.pg.SaveProfile(&db.LLMProfile{
		ID: id, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: false,
		Priority: priority, PoolExclude: poolExclude, Streaming: streaming,
		MaxTokens: maxTokens, MaxTokensField: maxTokensField, SessionHeaderKey: sessionHeaderKey,
		Retry: retry,
	})
	if err != nil {
		return err
	}
	// 全局默认已取消：新配置直接进动态池，按质量自动参与分配。
	s.refreshLLMQuality()
	return nil
}

// reapplyActiveProfile hot-reloads the engine from the dynamic pool so that
// saving a profile — or flipping a pool switch — takes effect without a restart.
//
// 动态池**不设全局默认**：当池被关闭、或自动分配被关闭时，池里没有任何配置可以
// 自动分配给未绑定的任务。此时必须**明确拆掉**全局 provider，而不是静默沿用上一次
// 构造的旧链——否则「关掉自动分配」在运行时根本不生效，未绑定任务仍会继续自动取模型。
// 回落顺序：动态池最优配置 → 环境变量配置 → 无（明确报错）。
func (s *Server) reapplyActiveProfile() {
	s.invalidateLLMPoolConfig()
	s.refreshLLMQuality()
	cfg, ok := s.loadLLMConfig()
	if !ok {
		if envCfg, envOK := agent.FromEnv(); envOK {
			if err := s.applyLLM(envCfg); err != nil {
				log.Printf("[engine] reapply env LLM config failed: %v", err)
				return
			}
			log.Printf("[engine] LLM reapplied from env: %s / %s", envCfg.Provider(), envCfg.Model)
			return
		}
		s.resetGlobalLLM()
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[engine] reapply pool LLM config failed: %v", err)
		return
	}
	log.Printf("[engine] LLM reapplied from dynamic pool: %s / %s", cfg.Provider(), cfg.Model)
}

// resetGlobalLLM tears down the global (unbound) LLM path. Used when the dynamic
// pool can no longer auto-assign anything: no global default exists by design,
// so unbound tasks must fail with a clear reason instead of silently reusing a
// provider built under the old switch state.
//
// 显式绑定的路径（Agent 绑定 / 任务链 / 对话选定）不受影响：它们走
// providerForProfile 与 per-profile 缓存，不经过全局 provider。
func (s *Server) resetGlobalLLM() {
	s.cfgMu.Lock()
	had := s.llmOn || s.llmProv != nil
	s.llmProv, s.llmDirect, s.chatAgent = nil, nil, nil
	s.llmCfg, s.llmProf, s.llmOn = agent.Config{}, "", false
	s.cfgMu.Unlock()
	if !had {
		return
	}
	// 丢掉按旧开关状态建好的 task bundle / per-profile chat agent，让它们下次按新状态重建。
	s.invalidateTaskAgents()
	s.invalidateProfileAgents()
	log.Printf("[engine] 动态 LLM 池当前不提供可自动分配的模型（池关闭或自动分配关闭）——" +
		"未绑定的任务将明确报错，不再沿用旧配置；显式指定模型的 Agent/任务不受影响")
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// nonStreamingResolver returns a resolver capturing a profile's streaming choice.
// The agents read it per run; a profile change rebuilds the agents (applyLLM),
// so the captured value is always the one in effect for this build.
func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

// maxTokensResolver mirrors nonStreamingResolver for the per-reply output cap.
func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	// Key/model/backend edits can add or rotate secrets; refresh the egress
	// fingerprints before any rebuilt agent can run.
	s.refreshGuardSecrets()
	var prov llm.Provider
	// 动态池路径：全局没有默认/激活配置。若 cfg 来自池内最优配置，就复用该
	// profile 的 provider 缓存——否则同一 profile 会有两个 provider、两个限流器，
	// 配额被算成两倍。旧的 is_default 语义已从这条路径移除。
	if best := s.bestPoolProfile(); best != nil {
		if bestCfg, ok := s.loadProfileConfig(best.ID); ok && bestCfg == cfg {
			prov, _, _ = s.providerForProfile(best.ID)
		}
	}
	if prov == nil {
		var err error
		prov, err = cfg.NewProviderWithLimiter(s.requestLimiterForProfile(0))
		if err != nil {
			return err
		}
		// Non-persisted/env configs do not have a profile cache key.
		s.cfgMu.Lock()
		profName := s.llmProf
		s.cfgMu.Unlock()
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled)
		prov = bindSideProvider(prov, cfg, 0, profName)
	}
	// 动态 LLM 池：全局路径没有默认/激活配置，所有未绑定任务按当前质量分
	// 每次调用重新排序并自动故障转移。绑定配置的路径仍由 providerForProfile 独占
	// （除非打开 bind_fallback）。
	prov = s.poolForGlobal(0, prov, cfg)
	s.cfgMu.Lock()
	// 旁路提问（side questions）继承主 Agent 的模型：全局路径下它同样走动态池，
	// 而不是钉在某一个 profile 上——否则池内排序变化时旁路仍用旧模型。
	s.llmDirect = prov
	s.cfgMu.Unlock()
	// No global planner/worker pair: every task runs on its own task-routed pair
	// (agentsForTask), resolved through the engine's authoritative resolver. Global
	// readiness (Ready()/llm_configured) is reported from s.llmOn, set below.

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	// chat stays the GLOBAL fallback since one ChatAgent serves many agent keys — its
	// per-agent binding is resolved at Chat time (runConversationSync →
	// chatAgentForProfile). The main-agent has no global instance: each task builds its
	// own via agentsForTask (task-routed), so nothing is constructed for it here.
	s.cfgMu.Lock()
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. 对话始终用激活配置。
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	// 对话也要能走「企业名 → 备案域名 → 子域名 → 扫描」：把平台侦察工具注入进去，
	// 否则对话只有 Bash/Read，遇到企业名只能手写查询或凭印象编域名。
	s.chatAgent.SetHostTools(s.chatReconTools())
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.chatAgent.SetNonStreaming(nonStreamingResolver(cfg))
	s.chatAgent.SetMaxTokens(maxTokensResolver(cfg))
	s.chatAgent.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(每 run 读)
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmOn = true
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or has no api key.
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" {
		return cfg, false
	}
	return cfg, true
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.m.pg.GetAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}

// resolveChatAgent picks the ChatAgent for one conversation: the agent's own
// binding or this conversation's chosen profile first, the global active config
// only as a fallback. Both the send precheck and the background runner MUST use
// this — resolving differently in the two paths is how a conversation that had
// picked a valid profile still got rejected with "LLM 未配置" when no global
// config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca := s.chatAgentRef()
	if eff := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(*eff); pa != nil {
			ca = pa
		}
	}
	return ca
}

// chatUnavailableReason explains why no ChatAgent could be resolved, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "尚未配置 LLM：请到 系统 → LLM 配置 添加一个配置"
		}
		if best := s.bestPoolProfile(); best != nil {
			return "" // 动态池里有可用配置，无需“默认/激活”配置
		}
	}
	return "LLM 未就绪，无法对话：请检查 系统 → LLM 配置是否有可用配置（已填 API Key 且未排除出池）"
}

// providerForProfile returns a cached provider+cfg for a profile id, so every agent
// bound/pinned to the same profile shares one provider instance (one rate limiter).
// ok=false when the profile is missing/invalid → caller falls back to the global pair.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	s.provCacheMu.Lock()
	if e := s.provByProfile[id]; e != nil {
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, agent.Config{}, false
	}
	profile, _ := s.m.pg.ProfileByID(id)
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfile(id)
	}
	if e := s.provByProfile[id]; e != nil { // lost the race → keep the winner
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	// Building the HTTP client does not perform network I/O. Keep this step
	// under the generation lock so a stale build cannot overwrite the retained
	// limiter's settings after a newer configuration has already been installed.
	prov, err := cfg.NewProviderWithLimiter(s.requestLimiterForProfileLocked(id))
	if err != nil {
		s.provCacheMu.Unlock()
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, agent.Config{}, false
	}
	if profile != nil {
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profile.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled)
		prov = bindSideProvider(prov, cfg, id, profile.Name)
	}
	s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg}
	log.Printf("[engine] built provider for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

func (s *Server) requestLimiterForProfile(id int64) *agent.RequestLimiter {
	s.provCacheMu.Lock()
	defer s.provCacheMu.Unlock()
	return s.requestLimiterForProfileLocked(id)
}

func (s *Server) requestLimiterForProfileLocked(id int64) *agent.RequestLimiter {
	if s.requestLimiters == nil {
		s.requestLimiters = make(map[int64]*agent.RequestLimiter)
	}
	if s.requestLimiters[id] == nil {
		s.requestLimiters[id] = &agent.RequestLimiter{}
	}
	return s.requestLimiters[id]
}

// chatAgentForProfile returns a ChatAgent built from a specific LLM profile, cached
// per profile id. Returns nil if the profile is missing or has no API key.
func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	cached := s.profChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(s.poolForBinding(id, prov, cfg), cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetHostTools(s.chatReconTools())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(每 run 读)
	s.profMu.Lock()
	if ex := s.profChatAgents[id]; ex != nil { // lost the race → keep the winner
		ca = ex
	} else {
		s.profChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerSideRoutes(mux)

	// Auth routes — exempt from JWT check (handled in requireAuth)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("GET /api/auth/captcha", s.authCaptcha)
	mux.HandleFunc("GET /api/auth/session", s.authSession)
	mux.HandleFunc("POST /api/auth/logout", s.authLogout)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)
	mux.HandleFunc("GET /api/basic-auth/check", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/settings/basic-auth", s.getBasicAuthSettings)
	mux.HandleFunc("PUT /api/settings/basic-auth", s.saveBasicAuthSettings)

	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/logs", s.getLogs)
	mux.HandleFunc("GET /api/logs/history", s.getLogsHistory)
	mux.HandleFunc("GET /api/logs/stream", s.streamLogs)

	// 页面一键更新。走的是默认的 JWT 鉴权（auth.go 只放行 /api/auth/* 和
	// /api/health），所以这几个改动程序自身的接口天然需要登录。
	mux.HandleFunc("GET /api/update/settings", s.getUpdateSettings)
	mux.HandleFunc("PUT /api/update/settings", s.putUpdateSettings)
	mux.HandleFunc("GET /api/update/check", s.updateCheck)
	mux.HandleFunc("POST /api/update/apply", s.updateApply)
	mux.HandleFunc("POST /api/update/rollback", s.updateRollback)
	mux.HandleFunc("GET /api/update/stream", s.updateStream)

	mux.HandleFunc("GET /api/tasks", s.listTasks)
	mux.HandleFunc("POST /api/tasks", s.createTask)
	// 漏洞报告：报告实体 + DOCX 模板管理
	mux.HandleFunc("GET /api/report-templates", s.listReportTemplates)
	mux.HandleFunc("POST /api/report-templates", s.uploadReportTemplate)
	mux.HandleFunc("DELETE /api/report-templates/{id}", s.deleteReportTemplate)
	mux.HandleFunc("GET /api/vuln-reports", s.listVulnReports)
	mux.HandleFunc("POST /api/vuln-reports/batch-export", s.batchExportVulnReports)
	mux.HandleFunc("POST /api/vuln-reports", s.createVulnReport)
	mux.HandleFunc("GET /api/vuln-reports/{id}", s.getVulnReport)
	mux.HandleFunc("PATCH /api/vuln-reports/{id}", s.updateVulnReport)
	mux.HandleFunc("DELETE /api/vuln-reports/{id}", s.deleteVulnReport)
	mux.HandleFunc("GET /api/vuln-reports/{id}/export", s.exportVulnReport)
	mux.HandleFunc("GET /api/task-categories", s.pgListTaskCategories)
	mux.HandleFunc("POST /api/task-categories", s.pgCreateTaskCategory)
	mux.HandleFunc("PATCH /api/task-categories/{id}", s.pgRenameTaskCategory)
	mux.HandleFunc("DELETE /api/task-categories/{id}", s.pgDeleteTaskCategory)
	mux.HandleFunc("POST /api/tasks/category/batch", s.updateTasksCategoryBatch)
	mux.HandleFunc("GET /api/task-templates", s.pgListTaskTemplates)
	mux.HandleFunc("POST /api/task-templates", s.pgCreateTaskTemplate)
	mux.HandleFunc("PATCH /api/task-templates/{id}", s.pgUpdateTaskTemplate)
	mux.HandleFunc("DELETE /api/task-templates/{id}", s.pgDeleteTaskTemplate)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("PATCH /api/tasks/{id}", s.updateTaskMetadata)
	mux.HandleFunc("PATCH /api/tasks/{id}/budget", s.updateTaskBudget) // R23：跑动中改预算
	mux.HandleFunc("PATCH /api/tasks/{id}/category", s.updateTaskCategory)
	// 任务级资产拦截/允许规则
	mux.HandleFunc("GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule)
	mux.HandleFunc("PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules/{rid}/toggle", s.taskInterceptToggleRule)
	mux.HandleFunc("POST /api/tasks/control/batch", s.controlTasksBatch)
	// P1 2026-12-17: 显式重开（替代 goal 编辑的副作用复活）
	mux.HandleFunc("POST /api/tasks/{id}/reopen", s.reopenTask)
	mux.HandleFunc("POST /api/tasks/reopen/batch", s.reopenTasksBatch)
	// P1 2026-12-17: 显式插队到 FIFO 队首
	mux.HandleFunc("POST /api/tasks/{id}/promote", s.promoteTaskHTTP)
	mux.HandleFunc("POST /api/tasks/delete/batch", s.deleteTasksBatch)
	mux.HandleFunc("GET /api/task-archives", s.listTaskArchives)
	mux.HandleFunc("GET /api/task-archives/{id}", s.getTaskArchive)
	mux.HandleFunc("POST /api/tasks/{id}/archive", s.queueTaskArchive)
	mux.HandleFunc("POST /api/tasks/archive/batch", s.queueTaskArchivesBatch)
	mux.HandleFunc("POST /api/task-archives/{id}/restore", s.queueTaskArchiveRestore)
	mux.HandleFunc("POST /api/task-archives/restore/batch", s.restoreTaskArchivesBatch)
	mux.HandleFunc("DELETE /api/task-archives/{id}", s.queueTaskArchiveDelete)
	mux.HandleFunc("POST /api/task-archives/delete/batch", s.deleteTaskArchivesBatch)
	mux.HandleFunc("GET /api/tasks/{id}/coverage", s.taskCoverage)
	mux.HandleFunc("GET /api/tasks/{id}/coverage-graph", s.taskCoverageGraph)
	mux.HandleFunc("GET /api/tasks/{id}/asset-refs", s.taskAssetRefs)
	mux.HandleFunc("POST /api/tasks/{id}/assets", s.attachTaskAssets)
	mux.HandleFunc("DELETE /api/tasks/{id}/assets/{assetID}", s.detachTaskAsset)
	mux.HandleFunc("GET /api/tasks/{id}/intent-assets", s.taskIntentAssets)

	// 工作空间文件管理器（针对 workDir）
	mux.HandleFunc("GET /api/workspace/list", s.wsList)
	mux.HandleFunc("GET /api/workspace/search", s.wsSearch)
	mux.HandleFunc("GET /api/workspace/read", s.wsRead)
	mux.HandleFunc("POST /api/workspace/write", s.wsWrite)
	mux.HandleFunc("POST /api/workspace/mkdir", s.wsMkdir)
	mux.HandleFunc("DELETE /api/workspace/delete", s.wsDelete)
	mux.HandleFunc("GET /api/workspace/download", s.wsDownload)
	mux.HandleFunc("POST /api/workspace/upload", s.wsUpload)
	mux.HandleFunc("GET /api/tasks/{id}/scope", s.taskScopeList)
	mux.HandleFunc("POST /api/tasks/{id}/scope", s.taskScopeAdd)
	mux.HandleFunc("DELETE /api/tasks/{id}/scope/{sid}", s.taskScopeDelete)
	mux.HandleFunc("GET /api/tasks/{id}/goals", s.listGoals)                       // 目标管理:列出本任务全部目标
	mux.HandleFunc("POST /api/tasks/{id}/goals", s.addGoal)                        // 目标管理:人工新增目标(复活任务)
	mux.HandleFunc("PATCH /api/tasks/{id}/goals/{gid}", s.editGoal)                // 目标管理:修改目标(复活任务)
	mux.HandleFunc("DELETE /api/tasks/{id}/goals/{gid}", s.deleteGoal)             // 目标管理:硬删除目标(不复活)
	mux.HandleFunc("GET /api/tasks/{id}/constraints", s.listConstraints)           // 约束管理:列出本任务操作约束
	mux.HandleFunc("POST /api/tasks/{id}/constraints", s.addConstraint)            // 约束管理:新增约束(不通知 planner)
	mux.HandleFunc("PATCH /api/tasks/{id}/constraints/{cid}", s.editConstraint)    // 约束管理:修改约束
	mux.HandleFunc("DELETE /api/tasks/{id}/constraints/{cid}", s.deleteConstraint) // 约束管理:删除约束
	mux.HandleFunc("POST /api/tasks/{id}/control", s.control)
	mux.HandleFunc("PUT /api/tasks/{id}/llm", s.updateTaskLLMProfiles)
	mux.HandleFunc("GET /api/tasks/{id}/llm/resolution", s.taskLLMResolutionHandler)
	mux.HandleFunc("GET /api/tasks/{id}/llm-health", s.taskLLMHealth)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/rerun", s.rerunIntent)    // 重跑单条 blocked/exhausted/stopped 意图
	mux.HandleFunc("POST /api/tasks/{id}/intents/rerun-blocked", s.rerunBlocked) // 批量重跑本任务全部 blocked 意图
	mux.HandleFunc("POST /api/active", s.setActive)

	mux.HandleFunc("GET /api/llm", s.getLLM)
	mux.HandleFunc("POST /api/llm", s.setLLM)
	mux.HandleFunc("POST /api/llm/test", s.testLLM)

	// asset system
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/assets/counts", s.assetCounts)
	// 结构化筛选与导出。filter/facets/export 是字面量段，比 {id} 更具体，
	// 不会被 /api/assets/{id}/intelligence 抢走。
	mux.HandleFunc("GET /api/assets/filter", s.listAssetsFiltered)
	mux.HandleFunc("GET /api/assets/filter/facets", s.assetFilterFacets)
	mux.HandleFunc("GET /api/assets/export", s.exportAssets)
	mux.HandleFunc("POST /api/assets", s.insertAssets)
	mux.HandleFunc("DELETE /api/assets", s.deleteAssets)

	// company system
	mux.HandleFunc("GET /api/companies", s.listCompanies)
	mux.HandleFunc("POST /api/companies", s.createCompany)
	mux.HandleFunc("GET /api/companies/{id}", s.getCompany)
	mux.HandleFunc("DELETE /api/companies/{id}", s.deleteCompany)
	mux.HandleFunc("POST /api/companies/delete/batch", s.deleteCompaniesBatch)
	mux.HandleFunc("POST /api/companies/{id}/scope", s.addCompanyScope)
	// 企业「更新」：一键重跑 ICP 查询 + 子域名枚举 + 资产测绘。
	mux.HandleFunc("POST /api/companies/{id}/refresh", s.refreshCompany)
	mux.HandleFunc("POST /api/companies/reattribute", s.reattribute)

	mux.HandleFunc("GET /api/exploration/frontier", s.frontier)
	mux.HandleFunc("GET /api/exploration/findings", s.findings)
	mux.HandleFunc("GET /api/exploration/findings/groups", s.findingGroups)
	mux.HandleFunc("GET /api/exploration/findings/systems", s.findingSystems)
	mux.HandleFunc("GET /api/exploration/finding-cases", s.listFindingCases)
	mux.HandleFunc("POST /api/exploration/finding-cases", s.mergeFindingCase)
	mux.HandleFunc("GET /api/exploration/finding-cases/{id}", s.getFindingCase)
	mux.HandleFunc("GET /api/exploration/finding-cases/{id}/members", s.getFindingCaseMembers)
	mux.HandleFunc("DELETE /api/exploration/finding-cases/{id}/members/{fid}", s.removeFindingCaseMember)
	mux.HandleFunc("PUT /api/exploration/finding-cases/{id}/report", s.updateCaseReport)
	mux.HandleFunc("GET /api/exploration/finding-case-suggestions", s.caseSuggestions)
	mux.HandleFunc("POST /api/exploration/finding-case-suggestions/{id}", s.resolveCaseSuggestion)
	mux.HandleFunc("POST /api/exploration/finding-case-review", s.reviewFindingCases)
	mux.HandleFunc("GET /api/exploration/finding-case-review", s.caseReviewRuns)
	mux.HandleFunc("GET /api/exploration/findings/asset-tree", s.findingAssetTree)
	mux.HandleFunc("GET /api/exploration/findings/stats", s.findingStats)
	mux.HandleFunc("GET /api/exploration/findings/export", s.findingsExport)
	mux.HandleFunc("GET /api/exploration/findings/ids", s.findingIDs)
	s.registerFindingTraffic(mux)
	mux.HandleFunc("GET /api/exploration/findings/{id}", s.getFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/lineage", s.findingLineage)
	mux.HandleFunc("GET /api/exploration/findings/{id}/events", s.listFindingReviewEvents)
	mux.HandleFunc("GET /api/exploration/findings/{id}/screenshots", s.listFindingScreenshots)
	mux.HandleFunc("POST /api/exploration/findings/{id}/screenshots", s.addFindingScreenshot)
	mux.HandleFunc("POST /api/exploration/findings/{id}/screenshot/auto", s.autoFindingScreenshot)
	mux.HandleFunc("POST /api/exploration/findings/{id}/screenshot/page", s.pageFindingScreenshot)
	mux.HandleFunc("POST /api/exploration/findings/screenshots/auto", s.autoFindingScreenshots)
	mux.HandleFunc("POST /api/exploration/findings/{id}/deepen", s.deepenFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/retests", s.listFindingRetests)
	mux.HandleFunc("GET /api/exploration/findings/retests/active", s.listActiveFindingRetests)
	mux.HandleFunc("POST /api/exploration/findings/{id}/retests", s.startFindingRetest)
	mux.HandleFunc("PATCH /api/exploration/findings/{id}", s.patchFinding)
	mux.HandleFunc("DELETE /api/exploration/findings/{id}", s.deleteFinding)
	mux.HandleFunc("POST /api/exploration/findings/delete/batch", s.deleteFindingsBatch)
	mux.HandleFunc("GET /api/exploration/intents", s.intents)
	mux.HandleFunc("GET /api/exploration/graph", s.explorationGraph)
	mux.HandleFunc("GET /api/exploration/nodes", s.explorationNodes)
	mux.HandleFunc("GET /api/exploration/activity", s.activity)
	mux.HandleFunc("GET /api/exploration/activity/latest", s.activityLatest)
	mux.HandleFunc("GET /api/exploration/activity/history", s.activityHistory)
	mux.HandleFunc("GET /api/exploration/main-sessions", s.mainSessions)
	mux.HandleFunc("POST /api/exploration/main-session/new", s.newMainSession)
	mux.HandleFunc("GET /api/exploration/activity/stream", s.streamActivity)
	mux.HandleFunc("GET /api/exploration/activity/{seq}", s.activityDetail)
	mux.HandleFunc("GET /api/exploration/tokens", s.tokenStats)
	mux.HandleFunc("GET /api/tokens/daily", s.tokenDailyStats)
	mux.HandleFunc("GET /api/tokens/conversations", s.conversationTokens)
	mux.HandleFunc("GET /api/tokens/usage", s.pgUsageStats) // 全局 llm_usage 聚合（仪表盘新版视图）

	mux.HandleFunc("GET /api/audit", s.getAudit)
	// P1 操作审计一键导出（含授权书引用与操作者）；?format=md 出 Markdown。
	mux.HandleFunc("GET /api/audit/export", s.exportOperationAudit)
	mux.HandleFunc("POST /api/gc", s.gc)
	mux.HandleFunc("GET /api/traffic", s.getTraffic)
	mux.HandleFunc("GET /api/traffic/hosts", s.getTrafficHosts)
	// 请求重发：把改过的原始报文按字节发出去，响应回给前端（不落库，落库走抓包代理）。
	s.registerRepeater(mux)
	mux.HandleFunc("DELETE /api/traffic", s.deleteTraffic)
	mux.HandleFunc("DELETE /api/traffic/hosts", s.deleteTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic/all", s.deleteAllTraffic)
	mux.HandleFunc("GET /api/traffic/exchange", s.getTrafficExchange)
	mux.HandleFunc("GET /api/traffic/blob", s.getTrafficBlob)
	mux.HandleFunc("GET /api/commands", s.pgListCommands)
	mux.HandleFunc("GET /api/commands/stats", s.pgToolStats) // 按工具聚合调用次数

	// 通用滑块验证码求解（纯图像，扫描基线 / 深度利用 / agent 共用）
	mux.HandleFunc("POST /api/captcha/slider", s.solveSliderCaptcha)

	// POC 模板库（Jingwei 二开）
	mux.HandleFunc("GET /api/pocs", s.pgListPOCs)
	mux.HandleFunc("GET /api/pocs/stats", s.pgPOCStats)
	mux.HandleFunc("POST /api/pocs", s.pgCreatePOC)
	mux.HandleFunc("POST /api/pocs/run", s.pgRunPOCs)
	mux.HandleFunc("POST /api/pocs/scan", s.pgScanPOCs)
	mux.HandleFunc("POST /api/pocs/sync-nuclei", s.pgSyncNucleiPOCs)
	mux.HandleFunc("GET /api/pocs/sync-nuclei", s.pgNucleiSyncStatus)
	mux.HandleFunc("GET /api/pocs/{id}", s.pgGetPOC)
	mux.HandleFunc("PATCH /api/pocs/{id}", s.pgUpdatePOC)
	mux.HandleFunc("DELETE /api/pocs/{id}", s.pgDeletePOC)

	// GitHub 公开 PoC 检索（按需查询，不定时拉取、不入库）
	mux.HandleFunc("GET /api/github-poc", s.githubPoCHandler)

	// 国产软件 POC 目录：与 Official nuclei 同步隔离的分类/指纹元数据
	// CVE 情报与 PoC 采集
	mux.HandleFunc("GET /api/cve-poc/settings", s.cvePocSettingsGet)
	mux.HandleFunc("PUT /api/cve-poc/settings", s.cvePocSettingsPut)
	mux.HandleFunc("GET /api/cve-poc/stats", s.cvePocStatsHandler)
	mux.HandleFunc("GET /api/cve-poc/targets", s.cvePocTargetsHandler)
	mux.HandleFunc("GET /api/cve-poc/runs", s.cvePocRunsHandler)
	mux.HandleFunc("POST /api/cve-poc/run", s.cvePocRunHandler)
	mux.HandleFunc("GET /api/pocs/catalog", s.pocCatalogHandler)
	mux.HandleFunc("GET /api/pocs/catalog/summary", s.pocCatalogSummaryHandler)
	mux.HandleFunc("POST /api/pocs/catalog/enable", s.pocCatalogSetEnable)

	// 无 LLM 自动化漏扫：资产发现 → 指纹 → POC 匹配 → nuclei
	mux.HandleFunc("GET /api/overview", s.overviewHandler)
	mux.HandleFunc("GET /api/scans", s.listScanTasks)
	mux.HandleFunc("POST /api/scans", s.createScanTask)
	mux.HandleFunc("GET /api/scans/{id}", s.getScanTask)
	mux.HandleFunc("DELETE /api/scans/{id}", s.deleteScanTask)
	mux.HandleFunc("POST /api/scans/delete/batch", s.deleteScanTasksBatch)
	mux.HandleFunc("POST /api/scans/{id}/cancel", s.cancelScanTask)
	mux.HandleFunc("POST /api/scans/{id}/rerun", s.rerunScanTask)
	mux.HandleFunc("POST /api/scans/{id}/resume", s.resumeScanTask)
	mux.HandleFunc("POST /api/scans/{id}/pause", s.pauseScanTask)
	mux.HandleFunc("POST /api/scans/{id}/unpause", s.unpauseScanTask)
	mux.HandleFunc("POST /api/scans/control/batch", s.controlScanTasksBatch)
	mux.HandleFunc("GET /api/scans/{id}/assets", s.listScanTaskAssets)
	mux.HandleFunc("GET /api/scans/{id}/results", s.listScanTaskResults)
	mux.HandleFunc("GET /api/scans/{id}/auto", s.getScanAuto)
	mux.HandleFunc("GET /api/scans/{id}/diff", s.scanDiffHandler)

	// ICP 备案资产测绘：企业名称 → 工信部备案查询 → 域名/IP（agent 工具 query_icp 与预扫回退共用）
	mux.HandleFunc("POST /api/icp/query", s.icpQueryHandler)
	mux.HandleFunc("GET /api/icp/queries", s.icpQueriesHandler)         // 历史查询回放（分页）
	mux.HandleFunc("GET /api/icp/export", s.icpExportHandler)           // 历史查询导出 CSV
	mux.HandleFunc("POST /api/icp/query-batch", s.icpQueryBatchHandler) // 3 并发独立会话批量查询
	// 验证码截图（滑块主图）入库回看：列表只给元数据，单张直出 PNG。

	// 弱口令检测（独立模块）：任务、结果与协议目录
	mux.HandleFunc("GET /api/credscan/protocols", s.credProtocols)
	mux.HandleFunc("GET /api/credscan/dicts", s.listCredDicts)
	mux.HandleFunc("POST /api/credscan/dicts", s.saveCredDict)
	mux.HandleFunc("DELETE /api/credscan/dicts/{name}", s.deleteCredDict)
	mux.HandleFunc("GET /api/credscan/tasks", s.listCredTasks)
	mux.HandleFunc("POST /api/credscan/tasks", s.createCredTask)
	mux.HandleFunc("POST /api/credscan/tasks/batch-delete", s.batchDeleteCredTasks)
	mux.HandleFunc("GET /api/credscan/tasks/{id}", s.getCredTask)
	mux.HandleFunc("DELETE /api/credscan/tasks/{id}", s.deleteCredTask)
	mux.HandleFunc("POST /api/credscan/tasks/{id}/cancel", s.cancelCredTask)
	mux.HandleFunc("POST /api/credscan/tasks/{id}/pause", s.pauseCredTask)
	mux.HandleFunc("POST /api/credscan/tasks/{id}/unpause", s.unpauseCredTask)
	mux.HandleFunc("GET /api/credscan/tasks/{id}/results", s.listCredTaskResults)
	mux.HandleFunc("GET /api/credscan/tasks/{id}/report", s.credTaskReport)

	// 子域名枚举（独立模块）：任务、结果、口径与报告
	mux.HandleFunc("GET /api/subdomain/options", s.subdomainOptions)
	mux.HandleFunc("GET /api/subdomain/tasks", s.listSubdomainTasks)
	mux.HandleFunc("POST /api/subdomain/tasks", s.createSubdomainTask)
	mux.HandleFunc("POST /api/subdomain/tasks/batch-delete", s.batchDeleteSubdomainTasks)
	mux.HandleFunc("GET /api/subdomain/tasks/{id}", s.getSubdomainTask)
	mux.HandleFunc("POST /api/subdomain/tasks/{id}/cancel", s.cancelSubdomainTask)
	mux.HandleFunc("POST /api/subdomain/tasks/{id}/pause", s.pauseSubdomainTask)
	mux.HandleFunc("POST /api/subdomain/tasks/{id}/unpause", s.unpauseSubdomainTask)
	mux.HandleFunc("GET /api/subdomain/tasks/{id}/results", s.listSubdomainResults)
	mux.HandleFunc("GET /api/subdomain/tasks/{id}/report", s.subdomainReportMarkdown)

	// 深度利用：漏洞验证 / 漏洞利用 / WAF 绕过 / Webshell 注入 / Webshell 管理
	mux.HandleFunc("GET /api/deep/tasks", s.listDeepTasks)
	mux.HandleFunc("POST /api/deep/tasks", s.createDeepTask)
	mux.HandleFunc("GET /api/deep/tasks/{id}", s.getDeepTask)
	mux.HandleFunc("DELETE /api/deep/tasks/{id}", s.deleteDeepTask)
	mux.HandleFunc("POST /api/deep/tasks/{id}/cancel", s.cancelDeepTask)
	mux.HandleFunc("POST /api/deep/tasks/{id}/pause", s.pauseDeepTask)
	mux.HandleFunc("POST /api/deep/tasks/{id}/unpause", s.unpauseDeepTask)
	mux.HandleFunc("GET /api/deep/webshells", s.listWebshells)
	mux.HandleFunc("POST /api/deep/webshells", s.createWebshell)
	mux.HandleFunc("PUT /api/deep/webshells/{id}", s.updateWebshell)
	mux.HandleFunc("DELETE /api/deep/webshells/{id}", s.deleteWebshell)
	mux.HandleFunc("POST /api/deep/webshells/{id}/check", s.checkWebshell)
	mux.HandleFunc("GET /api/deep/webshells/{id}/payload", s.webshellPayload)
	mux.HandleFunc("POST /api/deep/webshells/{id}/rotate", s.rotateWebshellKey)
	// 载荷族（P15）：按 family_id 批量轮换 / 撤离同模板同密钥版本的壳。
	// 用独立路径避开与 /webshells/{id} 的路由模式冲突。
	mux.HandleFunc("POST /api/deep/webshell-families/{familyID}/rotate", s.rotateWebshellFamily)
	mux.HandleFunc("POST /api/deep/webshell-families/{familyID}/evacuate", s.evacuateWebshellFamily)
	// 大马：加密 v2 通道内的文件管理（列目录/读写/删除/重命名/权限）
	mux.HandleFunc("GET /api/deep/webshells/{id}/files", s.listWebshellFiles)
	mux.HandleFunc("GET /api/deep/webshells/{id}/file", s.readWebshellFile)
	mux.HandleFunc("POST /api/deep/webshells/{id}/file", s.writeWebshellFile)
	mux.HandleFunc("POST /api/deep/webshells/{id}/files/action", s.actionWebshellFiles)
	mux.HandleFunc("POST /api/deep/webshells/{id}/php-persist", s.phpSemiPersistWebshell)
	// 凭据库：全局凭据视图（跨任务）
	mux.HandleFunc("GET /api/deep/credentials", s.listGlobalCredentials)
	mux.HandleFunc("POST /api/deep/webshells/{id}/exec", s.execWebshellCommand)
	mux.HandleFunc("POST /api/deep/webshells/batch-exec", s.batchExecWebshellCommand)
	mux.HandleFunc("GET /api/deep/webshells/{id}/info", s.webshellInfo)
	// exec() 语境的命令编码助手：纯静态换算，不接触目标。
	mux.HandleFunc("POST /api/deep/exec-form", s.execForm)
	// Java 内存马：由 v2 JSP webshell 注入 filter/servlet/listener/valve/agent
	mux.HandleFunc("GET /api/deep/memshells", s.listJavaMemshells)
	mux.HandleFunc("GET /api/deep/memshells/{id}", s.getJavaMemshell)
	mux.HandleFunc("DELETE /api/deep/memshells/{id}", s.deleteJavaMemshell)
	mux.HandleFunc("POST /api/deep/memshells/{id}/check", s.checkJavaMemshell)
	mux.HandleFunc("POST /api/deep/memshells/{id}/exec", s.execJavaMemshell)
	mux.HandleFunc("GET /api/deep/webshells/{id}/memshells", s.listWebshellMemshells)
	mux.HandleFunc("POST /api/deep/webshells/{id}/memshells", s.deployJavaMemshell)
	mux.HandleFunc("GET /api/deep/java-chains/status", s.javaChainsStatus)
	// 内网两阶段 MVP：会话 / 隧道 / 范围审批 / 任务交接（与 agent 工具共用数据）
	s.registerIntranet(mux)
	// 反弹 shell：平台侧监听器 + 目标侧载荷（与内网会话分开的生命周期）。
	s.registerReverseShell(mux)
	// C2：把已落地的 webshell 升级成可编排 agent（心跳 + 任务队列）。
	s.registerC2(mux)
	// 内部突防规则引擎：不依赖 LLM 的自动决策（先规划、可审计、再执行）。
	s.registerIntranetAuto(mux)
	// 外部突防自动编排：扫描发现 → 自动接成验证/利用任务（只建任务，不绕 RCE 闸门）。
	s.registerExploitOrchestrator(mux)
	// 内网信息收集脚本库（F3）：脚本目录、按会话执行与历史。
	mux.HandleFunc("GET /api/intranet/scripts", s.listIntranetScripts)
	mux.HandleFunc("GET /api/intranet/sessions/{id}/scripts", s.listIntranetScriptRuns)
	mux.HandleFunc("POST /api/intranet/sessions/{id}/scripts", s.runIntranetScript)
	// 客户授权清单（F4）：guard 裁决的输入，属平台级配置，紧挨拦截规则注册。
	mux.HandleFunc("GET /api/authorizations", s.listAuthorizations)
	mux.HandleFunc("POST /api/authorizations", s.createAuthorization)
	mux.HandleFunc("DELETE /api/authorizations/{id}", s.deleteAuthorization)
	mux.HandleFunc("GET /api/managed-resources", s.listManagedResources)
	mux.HandleFunc("POST /api/managed-resources/{id}/release", s.releaseManagedResource)
	mux.HandleFunc("GET /api/managed-resources/audit", s.auditLocalPortsHandler)
	mux.HandleFunc("GET /api/llm/records", s.pgListLLMRecords)
	mux.HandleFunc("DELETE /api/llm/records", s.pgDeleteLLMRecords)
	mux.HandleFunc("GET /api/llm/records/tasks", s.pgLLMTasks)
	mux.HandleFunc("GET /api/llm/records/by-model", s.pgTokenByModel) // 按模型聚合本任务 token 用量
	mux.HandleFunc("GET /api/llm/records/{id}", s.pgGetLLMRecord)
	mux.HandleFunc("GET /api/tasks/{id}/intelligence", s.listIntelligence)
	mux.HandleFunc("GET /api/tasks/{id}/intelligence/{intelID}", s.getIntelligence)
	mux.HandleFunc("PATCH /api/tasks/{id}/intelligence/{intelID}", s.updateIntelligence)
	mux.HandleFunc("POST /api/tasks/{id}/intelligence/{intelID}/credentials/retry", s.retryCredentials)
	mux.HandleFunc("GET /api/tasks/{id}/intelligence/{intelID}/traffic/{trafficID}", s.credentialTrafficDetail)
	mux.HandleFunc("GET /api/assets/{id}/intelligence/{intelID}/traffic/{trafficID}", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("scope", "assets")
		s.credentialTrafficDetail(w, r)
	})
	mux.HandleFunc("GET /api/assets/{id}/intelligence", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("scope", "assets")
		s.listIntelligence(w, r)
	})
	mux.HandleFunc("GET /api/assets/{id}/intelligence/{intelID}", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("scope", "assets")
		s.getIntelligence(w, r)
	})
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	// 签名密钥轮换后的自检与补救（G3）：自检只读；补救接口默认按 dry_run 演练，
	// 真执行要显式 dry_run=false。
	mux.HandleFunc("GET /api/system/seal-audit", s.sealAuditHandler)
	mux.HandleFunc("POST /api/system/seal-remediation", s.sealRemediationHandler)
	// 漏洞 IM 推送。渠道是「多实例 + 各自过滤规则」的资源，因此独立成一组
	// REST 接口，而不是塞进扁平的 /api/settings 键值里。
	mux.HandleFunc("GET /api/notify/meta", s.notifyMeta)
	mux.HandleFunc("GET /api/notify/channels", s.notifyListChannels)
	mux.HandleFunc("POST /api/notify/channels", s.notifyCreateChannel)
	mux.HandleFunc("PATCH /api/notify/channels/{id}", s.notifyUpdateChannel)
	mux.HandleFunc("DELETE /api/notify/channels/{id}", s.notifyDeleteChannel)
	mux.HandleFunc("POST /api/notify/channels/{id}/test", s.notifyTestChannel)
	mux.HandleFunc("GET /api/notify/deliveries", s.notifyListDeliveries)
	mux.HandleFunc("POST /api/notify/deliveries/{id}/retry", s.notifyRetryDelivery)
	mux.HandleFunc("POST /api/settings/web-search/test", s.testWebSearch)
	mux.HandleFunc("GET /api/report", s.getReport)
	mux.HandleFunc("GET /api/chat/mentions", s.searchChatMentions)
	mux.HandleFunc("POST /api/chat", s.chat)
	mux.HandleFunc("POST /api/chat/upload", s.chatUpload) // 方式1 文件上传:落到会话/任务工作目录 uploads/
	mux.HandleFunc("GET /api/tasks/{id}/chat/status", s.taskChatStatus)
	mux.HandleFunc("POST /api/tasks/{id}/chat/stop", s.stopChat)

	// --- 管理后台 API (PostgreSQL 数据源; 新版数据库与管理后台方案) ---
	mux.HandleFunc("DELETE /api/tasks/{id}", s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	mux.HandleFunc("GET /api/conversations", s.pgListConversations)
	mux.HandleFunc("POST /api/conversations", s.pgCreateConversation)
	mux.HandleFunc("POST /api/conversations/delete/batch", s.pgDeleteConversationsBatch)
	mux.HandleFunc("PATCH /api/conversations/{id}", s.pgRenameConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}/profile", s.pgUpdateConversation)
	mux.HandleFunc("DELETE /api/conversations/{id}", s.pgDeleteConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages", s.pgConversationMessages)
	mux.HandleFunc("POST /api/conversations/{id}/messages", s.pgSendConversationMessage)
	mux.HandleFunc("POST /api/conversations/{id}/stop", s.pgStopConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages/{seq}", s.pgConversationMsgDetail)

	mux.HandleFunc("GET /api/agents", s.pgListAgents)
	mux.HandleFunc("POST /api/agents", s.pgCreateAgent)
	mux.HandleFunc("GET /api/agents/{key}", s.pgGetAgent)
	mux.HandleFunc("PATCH /api/agents/{key}", s.pgUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{key}", s.pgDeleteAgent)
	mux.HandleFunc("PUT /api/agents/{key}/config", s.pgSaveAgentConfig)
	mux.HandleFunc("PUT /api/agents/{key}/prompt", s.pgSavePrompt)
	mux.HandleFunc("POST /api/agents/{key}/prompt/reset", s.pgResetPrompt)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup", s.pgSaveWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/reset", s.pgResetWrapup)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup/task-timeout", s.pgSaveTaskTimeoutWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/task-timeout/reset", s.pgResetTaskTimeoutWrapup)
	mux.HandleFunc("GET /api/agents/{key}/triggers", s.pgListTriggers)
	mux.HandleFunc("POST /api/agents/{key}/triggers", s.pgCreateTrigger)
	mux.HandleFunc("PATCH /api/triggers/{id}", s.pgUpdateTrigger)
	mux.HandleFunc("DELETE /api/triggers/{id}", s.pgDeleteTrigger)
	mux.HandleFunc("GET /api/agents/{key}/prompts", s.pgListPromptVersions)
	mux.HandleFunc("GET /api/agents/{key}/variables", s.pgPromptVars)
	mux.HandleFunc("POST /api/agents/{key}/prompt/preview", s.pgPreviewPrompt)
	mux.HandleFunc("GET /api/agents/{key}/visibility", s.pgGetAgentVisibility)
	mux.HandleFunc("PUT /api/agents/{key}/visibility", s.pgSetAgentVisibility)
	// 内置工具目录（描述/参数默认值可改、按 agent 绑定；key 与 handler 在代码层）
	mux.HandleFunc("GET /api/tools", s.pgListTools)
	mux.HandleFunc("PUT /api/tools/{key}", s.pgUpdateTool)
	mux.HandleFunc("POST /api/tools/custom", s.pgCreateCustomTool)
	mux.HandleFunc("POST /api/tools/custom/test", s.pgTestCustomTool)
	mux.HandleFunc("PUT /api/tools/custom/{key}", s.pgUpdateCustomTool)
	mux.HandleFunc("DELETE /api/tools/custom/{key}", s.pgDeleteCustomTool)
	mux.HandleFunc("POST /api/settings/python/detect", s.pgDetectPython)
	mux.HandleFunc("POST /api/tools/{key}/reset", s.pgResetTool)
	// MCP CRUD
	mux.HandleFunc("GET /api/mcp", s.pgListMCP)
	mux.HandleFunc("POST /api/mcp", s.pgSaveMCP)
	mux.HandleFunc("DELETE /api/mcp/{id}", s.pgDeleteMCP)
	mux.HandleFunc("GET /api/mcp/{id}/tools", s.pgMCPTools)
	mux.HandleFunc("POST /api/mcp/{id}/refresh", s.pgRefreshMCP)
	// Skill CRUD (文件系统)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("POST /api/skills", s.fsCreateSkill)
	mux.HandleFunc("POST /api/skills/upload", s.fsUploadSkill)
	mux.HandleFunc("DELETE /api/skills/{name}", s.fsDeleteSkill)
	mux.HandleFunc("GET /api/skills/missing", s.fsMissingSkills)   // 未命中(想调但不存在)的 skill 名
	mux.HandleFunc("GET /api/skills/{name}/usage", s.fsSkillUsage) // 单个 skill 的最近调用
	mux.HandleFunc("PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta)
	mux.HandleFunc("POST /api/skills/{name}/dirs", s.fsCreateDir)
	mux.HandleFunc("GET /api/skills/{name}/files", s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	mux.HandleFunc("PUT /api/skills/{name}/files/{file...}", s.fsWriteFile)
	mux.HandleFunc("DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath)
	// MCP 资源侧可见性（更具体的 skill 路由会优先匹配）
	mux.HandleFunc("GET /api/visibility/{kind}/{id}", s.pgResourceVisibility)
	mux.HandleFunc("POST /api/visibility/toggle", s.pgToggleVisibility)
	// Skill 可见性（按名称，更具体，优先于上面的通配路由）
	mux.HandleFunc("GET /api/visibility/skill/{name}", s.pgSkillVisibility)
	mux.HandleFunc("POST /api/visibility/skill/toggle", s.pgToggleSkillVisibility)
	// LLM 多 profile
	mux.HandleFunc("GET /api/llm/profiles", s.pgListProfiles)
	mux.HandleFunc("POST /api/llm/profiles", s.pgSaveProfile)
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", s.pgDeleteProfile)
	mux.HandleFunc("POST /api/llm/profiles/active", s.pgActivateProfile)
	mux.HandleFunc("GET /api/llm/retry-policy", s.pgGetLLMRetryPolicy)
	mux.HandleFunc("POST /api/llm/retry-policy", s.pgSaveLLMRetryPolicy)
	mux.HandleFunc("GET /api/llm/pool", s.pgLLMPoolStatus)
	mux.HandleFunc("POST /api/llm/pool/reset", s.pgLLMPoolReset)
	mux.HandleFunc("POST /api/llm/models", s.pgListModels)

	// 拦截规则管理
	mux.HandleFunc("GET /api/intercept/rules", s.interceptListRules)
	mux.HandleFunc("POST /api/intercept/rules", s.interceptCreateRule)
	mux.HandleFunc("PUT /api/intercept/rules/{id}", s.interceptUpdateRule)
	mux.HandleFunc("DELETE /api/intercept/rules/{id}", s.interceptDeleteRule)
	mux.HandleFunc("POST /api/intercept/rules/{id}/toggle", s.interceptToggleRule)

	// 资产拦截规则管理（全局黑名单：域名/IP/URL/CIDR）
	mux.HandleFunc("GET /api/asset-intercept/rules", s.assetInterceptListRules)
	mux.HandleFunc("POST /api/asset-intercept/rules", s.assetInterceptCreateRule)
	mux.HandleFunc("PUT /api/asset-intercept/rules/{id}", s.assetInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/asset-intercept/rules/{id}", s.assetInterceptDeleteRule)
	mux.HandleFunc("POST /api/asset-intercept/rules/{id}/toggle", s.assetInterceptToggleRule)

	mux.HandleFunc("GET /api/intercept/pending", s.interceptListPending)
	mux.HandleFunc("GET /api/intercept/pending/{id}", s.interceptGetOne)
	mux.HandleFunc("POST /api/intercept/pending/{id}/decide", s.interceptDecide)
	mux.HandleFunc("GET /api/intercept/history", s.interceptHistory)
	mux.HandleFunc("GET /api/intercept/history/{id}", s.interceptDetail)
	mux.HandleFunc("GET /api/intercept/history/{id}/execution", s.interceptExecution)
	mux.HandleFunc("GET /api/intercept/task/{taskID}", s.interceptListTaskItems)
	mux.HandleFunc("GET /api/intercept/tool-config", s.interceptGetToolConfig)
	mux.HandleFunc("PUT /api/intercept/tool-config", s.interceptSetToolConfig)
	mux.HandleFunc("GET /api/intercept/judge", s.interceptGetJudgeConfig)
	mux.HandleFunc("PUT /api/intercept/judge", s.interceptSetJudgeConfig)
	mux.HandleFunc("GET /api/intercept/judge/usage", s.interceptJudgeUsage) // 兜底审批累计 token 用量
	mux.HandleFunc("GET /api/intercept/guard/denials", s.guardDenialStats)  // 范围/禁令失败关闭的按任务计数

	// /api/* goes through CORS + JWT; everything else is served by the embedded
	// frontend (no JWT required; the optional Basic Auth gate wraps both). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	api := cors(s.requireAuth(mux))
	s.apiMux = mux // 给路由装配用例：见 routes_wired_test.go
	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.Handle("/", s.webuiHandler())
	return s.requireBasicAuth(root)
}

// --- handlers ---

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	// 前端据此把浏览器时钟对齐到服务端统一时间源（clock 包），
	// 并在版本号旁展示同一个时间。
	calibrations, calibratedAt, offset, lastDrift := clock.Stats()
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"service": "jingwei",
		"version": BuildVersion,
		"time": map[string]any{
			"now":           clock.Now().Format(clock.LayoutFull),
			"hms":           clock.TimeString(),
			"civil":         clock.CivilString(),
			"unix_ms":       clock.Now().UnixMilli(),
			"offset":        offset.String(),
			"calibrations":  calibrations,
			"calibrated_at": calibratedAt.Format(clock.LayoutFull),
			"last_drift":    lastDrift.String(),
			"interval":      clock.RecalibrateInterval.String(),
		},
	})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	intents, _ := t.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, _ := s.m.PG().TaskListMetricsAll()
	distinct, _ := s.m.pg.DistinctFindingStatsByTask()
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		// 列表只带截断后的描述/目标：任务页要展示这两列，全文会让 1000+ 任务
		// 的响应膨胀到 ~1.8MB；截断到 120 字符既保留可读信息又控制体积。
		dto.Description = truncateRunes(dto.Description, 120)
		dto.Goal = truncateRunes(dto.Goal, 120)
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		metric := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// prefer the live in-memory heartbeat (fresher) and fall back to the
		// persisted max activity time (survives restarts) for run-duration display.
		dto.LastActivity = metric.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.DistinctFindings = distinct[t.ID]
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// resume the engine for the opened task (idempotent — no-op if already running).
	// 排队中的任务:仅设为活跃可查看,不启动引擎(维持并发上限,由 reconcile 补位)。
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued {
		s.engine.Run(s.ctx, t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses/resumes a task's autonomous execution (planner + workers).
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	result, err := s.applyTaskControl(t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. A running
// worker is always stopped before state mutation/cleanup, preventing tool output
// that arrives after the user action from recreating deleted blackboard records.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法控制意图")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // cancel(删除)时必填:删除原因
		Mode   string `json:"mode"`   // cancel 专用:soft(默认,假删除)| hard(真删除,级联移除独占子孙)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rerunIntent 重跑一条没跑成功的意图(blocked/exhausted/stopped):把它置回 open,worker
// 会重新认领、从头再跑(已写回图谱的 fact/finding/asset 保留);若任务已终态/暂停则顺带复活。
// 用于「出错的 work 点击继续运行」——网络/LLM 抖动导致 blocked 后可一键重试。
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法重跑意图")
		return
	}
	defer s.engine.decInflight(t.ID)
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "该意图不是可重跑状态(仅 blocked/exhausted/stopped 可重跑)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s 意图 #%d 已重开(重跑)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked 批量重跑本任务全部 blocked 意图(适合一次网络/LLM 断连导致多条 blocked 后
// 一键全部重试),置回 open 并复活任务;返回重开的条数。
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法重跑意图")
		return
	}
	defer s.engine.decInflight(t.ID)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			copy := *intent
			before = append(before, &copy)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s 批量重开 %d 条 blocked 意图", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            s.llmCfg.Proxy,
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey // keep existing key if not re-entered
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeErr(w, 400, "api_key required")
		return
	}
	// Validate provider construction before persisting it as the active profile.
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	if err := s.saveLLMConfig(cfg); err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	if _, ok := s.loadLLMConfig(); !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string `json:"provider"`
		Model            string `json:"model"`
		BaseURL          string `json:"base_url"`
		Proxy            string `json:"proxy"`
		APIKey           string `json:"api_key"`
		ThinkingType     string `json:"thinking_type"`
		ReasoningEffort  string `json:"reasoning_effort"`
		ProfileID        *int64 `json:"profile_id"`         // 测已存 profile 时传入：api_key 为空则用它存的 key
		Streaming        *bool  `json:"streaming"`          // 省略=流式，与保存 profile 时同一套默认
		SessionHeaderKey string `json:"session_header_key"` // 非空=测试时也带该自定义会话头，值为一次性随机 session id
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	// mirror production: send the SAME thinking params so a provider that rejects the
	// reasoning_effort/thinking field fails the test too (no false "test ok, run 400").
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	// 同理，收发模式也照该 profile 的选择来：只支持其中一种通道的端点必须在这里就
	// 暴露，而不是等会话里才发现"测试通过的配置根本跑不动"。
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	// 自定义会话头名照该配置来：非空则测试请求也发这个头(值为一次性随机 session id，
	// 见 TestConnection)。opencode zen 等强制要求 x-opencode-session 的端点，缺了它
	// 直接 400，必须在测试路径上也带上，否则"对话通、测试 400"。
	cfg.SessionHeaderKey = req.SessionHeaderKey
	// API Key 解析优先级：表单输入 > 指定 profile 存的 key > 全局配置的 key。
	// 已存 profile 的 key 不回传浏览器，所以测试已存配置时表单为空，需从 DB 取。
	// 会话头名同理：表单未带时用已存 profile 的值兜底。
	if req.ProfileID != nil && (cfg.APIKey == "" || cfg.SessionHeaderKey == "") {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			if cfg.APIKey == "" {
				cfg.APIKey = p.APIKey
			}
			if cfg.SessionHeaderKey == "" {
				cfg.SessionHeaderKey = p.SessionHeaderKey
			}
		}
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "未提供 API Key"})
		return
	}
	// 重试参数【不】带进连接测试:测试有 30s 硬超时,把配置的重试次数/长间隔叠上去
	// 只会让一个本来能用的端点测成"超时失败"。测试看的是"这个端点通不通",重试节奏
	// 是跑起来之后的事。
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// 回传模型实际回复，让"测试通过"有据可查：看得见它确实说了话，而不只是 HTTP 200。
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
	})
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type createTaskReq struct {
	Name                 string   `json:"name,omitempty"` // 可选任务名称;省略/空=未命名
	CategoryID           *int64   `json:"category_id,omitempty"`
	Description          string   `json:"description"`
	Goal                 string   `json:"goal"`
	LLMProfileID         *int64   `json:"llm_profile_id,omitempty"`    // 指定运行本任务的 LLM 配置;省略/null=用激活配置
	LLMProfileIDs        []int64  `json:"llm_profile_ids,omitempty"`   // 有序任务级配置链;第一项初始生效
	SourceTaskIDs        []string `json:"source_task_ids,omitempty"`   // 仅直接、只读继承的来源任务
	CompanyIDs           []int64  `json:"company_ids,omitempty"`       // 关联企业范围并快照关联当前企业资产;不复制资产或强制生成意图
	TimeoutSeconds       int      `json:"timeout_seconds"`             // 任务级超时(秒);0/省略=不限时
	PlanHeartbeatSeconds int      `json:"plan_heartbeat_seconds"`      // planner 心跳触发间隔(秒);0/省略=默认600(10min);下限=默认=600,低于自动抬到600
	MaxRounds            int      `json:"max_rounds"`                  // R19 序 4：任务级预算闸门——规划轮数上限;0/省略=不限
	MaxInputTokens       int64    `json:"max_input_tokens"`            // R19 序 4：任务级预算闸门——累计输入 token 上限;0/省略=不限
	ScopeGranularity     string   `json:"scope_granularity"`           // R19 序 5：授权粒度，必选：ip_port(严格按清单 host:port) | by_ip(按 IP 授权全部端口)
	SeedFirstIntent      *bool    `json:"seed_first_intent,omitempty"` // 创建时直接下发一条种子意图(内容=描述+目标),让 worker 免等首轮 planner 直接开跑;省略/null=默认关闭,走标准先规划再执行。显式传 true 才开(CTF 常一 work 解决时可省掉开跑前的 planner 轮)。
	CoverageEnabled      *bool    `json:"coverage_enabled,omitempty"`  // 资产覆盖度功能;省略/null=默认开(true)。false=关闭覆盖度计算/展示/自动累积范围+隐藏 add_task_scope/list_untested_assets。company 关联不受影响。
	// InterceptRules 任务级资产拦截/允许规则(创建时录入,存 task_intercept_rules,不进全局表)。
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "未命名任务"
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	if req.MaxRounds < 0 {
		req.MaxRounds = 0
	}
	if req.MaxInputTokens < 0 {
		req.MaxInputTokens = 0
	}
	// R19 序 5：授权粒度是创建必选项——粒度错了等于授权口径错了，缺省不回退。
	gran, gerr := db.NormalizeScopeGranularity(req.ScopeGranularity)
	if gerr != nil {
		writeErr(w, 400, gerr.Error())
		return
	}
	req.ScopeGranularity = gran
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("关联任务最多选择 %d 个", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "关联任务 id 无效或重复")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("关联任务 #%d 不存在", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	// R24：描述写成「企业名|域名;域名」却没传 company_ids 时，自动认企业并绑定，
	// 否则任务在企业/资产/ICP 视图里是「未归属」，看起来像没建上。
	if len(req.CompanyIDs) == 0 {
		req.CompanyIDs = s.inferCompanyIDsFromDescription(req.Description)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("关联企业无效：最多选择 %d 个有效企业", db.MaxTaskCompanyCount))
		return
	}
	req.CompanyIDs = companyIDs
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "任务级拦截规则无效："+err.Error())
		return
	}
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name: strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		MaxRounds: req.MaxRounds, MaxInputTokens: req.MaxInputTokens,
		ScopeGranularity: req.ScopeGranularity,
		CoverageEnabled:  req.CoverageEnabled,
		InterceptRules:   interceptRules,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			writeErr(w, 400, "任务分类不存在或无效")
			return
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "关联企业不存在或无效")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] 新建任务 #%s «%s» 目标: %s", t.ID, req.Description, req.Goal)
	// 共享的建后流程(seed + 种子意图 + 后台目标分解 + engine.Run),与 spawn_task 复用同一段。
	// launchTask 内部异步,不阻塞 UI —— 目标分解在后台可见地进行。
	s.launchTask(t, req.Description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	writeJSON(w, 201, taskDTO(t, s.resolvedTaskStatus(t)))
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("LLM 配置 id 无效或重复")
		}
		seen[id] = true
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM 配置 #%d 不存在或未设置 API Key", id)
		}
	}
	return nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// 任何生命周期状态(含终态)都可以改链:任务结束后主 Agent 对话仍走这条链,
	// 模型不可用时不换链就等于把已完成任务的交互一起锁死。
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Profile edits affect only subsequent LLM calls. Existing in-flight calls
	// retain their provider. Concurrency reconciliation treats ActiveLLMCalls as a
	// live slot and postpones an unavailable task's pause/queue transition until
	// the call returns; a nudge lets an idle running task resume promptly.
	t.Notify()
	go s.reconcileConcurrency()
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL = regexp.MustCompile(`https?://[^\s'"]+`)
	// 必须整段匹配：早先用 \b 从任意文本里抠子串，会把 URL 路径段
	// （/uploads/upload.php 里的 upload.php）当成域名登记成授权目标。
	reIPPort = regexp.MustCompile(`^((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?$`)
	reDomain = regexp.MustCompile(`^((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?$`)
)

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	// 路径片段（/uploads/upload.php、./x、../y）不是目标。
	if strings.HasPrefix(text, "/") || strings.HasPrefix(text, "./") || strings.HasPrefix(text, "../") {
		return "", "", 0, false
	}
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

// maxSeedTargets 给一次 seed 的目标数封顶：清单是操作员贴进来的，长度不可控；
// 超出部分明确记日志「未登记」，不静默丢弃。
//
// 原值 32 对大清单是致命的：演练资产动辄上百条，前 32 条之外的既不进 scope
// 授权对、也不会被 prescan，等于「贴了但没生效」。放宽到 1024，并在超出时
// 仍然明确告警。
const maxSeedTargets = 1024

type seedTarget struct {
	scheme, host, rawURL string
	port                 int
}

func targetRawURL(scheme, host string, port int) string {
	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	return u
}

// parseTargetList 取出文本里**所有**可解析的目标，而不是第一个。操作员最常见的写法就是
// 一行一个 URL/IP，只 seed 第一条会让其余授权目标开局既不在资产图上、也不进预扫
// （2026-11-10 实机：12 条授权目标只有 1 条进了预扫，task_asset_links 长时间停在 3）。
func parseTargetList(text string) []seedTarget {
	seen := map[string]bool{}
	out := make([]seedTarget, 0, 8)
	for _, chunk := range strings.FieldsFunc(text, func(r rune) bool {
		switch r {
		case '\n', '\r', '\t', ' ', ',', ';', '|', '，', '；', '、', '。':
			return true
		}
		return false
	}) {
		scheme, host, port, ok := parseTarget(chunk)
		if !ok {
			continue
		}
		key := scheme + "|" + strings.ToLower(host) + "|" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, seedTarget{scheme: scheme, host: host, rawURL: targetRawURL(scheme, host, port), port: port})
		if len(out) >= maxSeedTargets {
			log.Printf("[seed] 目标清单超过 %d 条，其余未登记（请拆分任务或改用范围导入）", maxSeedTargets)
			break
		}
	}
	return out
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func (s *Server) seed(t *Task, text string) {
	cands := parseTargetList(text)
	if len(cands) == 0 {
		log.Printf("[seed] task %s: 未能从 %q 解析出目标 host/IP，不创建站点（请手动配置 scope）", t.ID, text)
		// 页面要能看到「为什么没动」：目标写成单位名称或纯说明文字时，
		// 任务会建成功但一个主机都解析不出来，此前只有日志里有痕迹。
		if len(extractCompanyNames(text)) > 0 {
			s.prescanLog(t, "seed", "目标未解析出域名/IP，但检测到企业名称：预扫阶段将自动做 ICP 备案资产测绘（需已配置 icp_ocr_url）")
		} else {
			s.prescanLog(t, "seed", "目标解析失败：请填域名、IP 或完整 URL（一行一个），不要填说明文字")
		}
		return
	}
	as := s.m.Assets()
	if as == nil {
		log.Printf("[seed] task %s: 资产存储不可用，%d 个目标未登记根资产", t.ID, len(cands))
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	begin, _ := t.Store.OriginFactID()
	gw := s.llmHost()
	registered := 0
	for _, c := range cands {
		// never treat the configured LLM gateway as a target
		if gw != "" && c.host == gw {
			log.Printf("[seed] task %s: 目标 %q 是 LLM 网关，拒绝作为渗透目标", t.ID, c.host)
			continue
		}
		var rootID int64
		var uerr error
		switch {
		case net.ParseIP(c.host) != nil:
			rootID, uerr = as.UpsertIP(db.UpsertIPReq{IP: c.host, TaskID: taskID})
		case c.scheme == "https" || c.scheme == "http":
			rootID, uerr = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: c.rawURL, TaskID: taskID})
		default:
			rootID, uerr = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: c.host, TaskID: taskID})
		}
		// 吞掉错误会让 rootID 保持 0，后续 anchor 与 SetTaskAssetSource 全部跳过：
		// 任务照跑，但资产图上没有根节点，且没有任何日志说明为什么。
		if uerr != nil {
			log.Printf("[seed] task %s: 初始化根资产 %q 失败: %v", t.ID, c.host, uerr)
			continue
		}
		if rootID <= 0 {
			continue
		}
		_ = as.SetTaskAssetSource(taskID, rootID, "task", "由任务描述或目标初始化", nil)
		// R19 序 5：把清单目标写成 task_scope(kind='target') 授权对——ip_port 严格粒度的
		// 范围硬约束按它判定；by_ip 粒度同样落账（审计「授权书清单到底是什么」）。写失败
		// 不阻断 seed，但必须留日志：ip_port 任务少了授权对等于全部拒绝，不是静默降级。
		if serr := as.AddTaskTargetScope(taskID, c.host, c.port); serr != nil {
			log.Printf("[seed] task %s: 登记 %q 授权对失败: %v", t.ID, c.host, serr)
		}
		// anchor the seeded assets to this task's begin root as lineage/provenance
		// (the asset graph is global and shared; anchoring no longer gates reads).
		if begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
		registered++
	}
	// 任务清单即范围声明：把写明的 host 登记成一条授权（note 标记归属任务），
	// 让 guard 的客户授权层对这些目标放行。agent 运行期自己枚举出来的目标
	// 不在其中，仍按原有授权判定拦。
	declared := make([]string, 0, len(cands))
	for _, c := range cands {
		declared = append(declared, c.host)
	}
	if derr := as.UpsertTaskDeclaration(taskID, t.Name, declared); derr != nil {
		log.Printf("[seed] task %s: 登记任务声明授权失败: %v", t.ID, derr)
	}
	log.Printf("[seed] task %s: 登记 %d/%d 个目标站点", t.ID, registered, len(cands))
	// 不在这里 Notify:首轮是否触发统一由 engine.Run 的 HasActiveIntent 决定(种子意图任务
	// 跳过首轮)。seed 早于 Run 执行,若在此 Notify 会 buffered 到通道、被 plannerLoop 启动时
	// 消费掉而绕过 Run 的门控 → 种子任务仍误触发首轮。
}

// seedFirstIntent writes ONE open intent (summary = 描述+目标) into the task's
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	summary := fmt.Sprintf("完成任务目标：%s（任务：%s）", t.Goal, t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: 下发种子意图失败: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: 已下发种子意图 #%d", t.ID, id)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	if metrics, err := s.m.PG().TaskListMetricsAll(); err == nil {
		metric := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		dto.LastActivity = metric.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
	}
	if distinct, err := s.m.PG().DistinctFindingStatsByTask(); err == nil {
		dto.DistinctFindings = distinct[t.ID]
	}
	writeJSON(w, 200, dto)
}

// taskCoverage returns a task's rough asset test coverage (denominator/tested/backlog).
func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	// 资产覆盖度功能关闭 → 短路返回 {enabled:false}，前端据此隐藏覆盖度卡片/进度。
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cov.Enabled = true
	writeJSON(w, 200, cov)
}

// taskCoverageGraph returns the force-directed asset coverage graph for a task:
// all in-scope assets (每种类型) + 连接用的根域名/公司节点, each carrying tested/in_scope.
func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

// taskAssetRefs returns the intents / facts / findings in this task anchored to a
// given asset id — powers the coverage-graph node drawer's「关联意图 / 关联事实」。
func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "需要 asset_id")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

// taskScopeList returns a task's scope rows (coverage denominator sources).
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scope": rows})
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, body.Reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// 无 task 参数 → 全局「发现」页：从独立 findings 表读取（任务删除后 finding 依然保留）。
	// 带 task 参数 → 仅该任务（任务概览/发现 Tab 用），从 exploration_nodes 读（任务在则节点在）。
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		// 带 page/limit → 服务端分页 {items,total,...}；不带 → 裸数组（dashboard 汇总用，
		// 与 intents 端点的兼容策略一致）。筛选/排序统一下推到 SQL。
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.m.pg.ListFindings(500)
			assets := s.resolveFindingAssets(fs)
			out := make([]FindingDTO, 0, len(fs))
			for _, f := range fs {
				out = append(out, findingFromDB(f, assets))
			}
			writeJSON(w, 200, out)
			return
		}
		page := findingPaginationParam(q.Get("page"), 1, 0)
		limit := findingPaginationParam(q.Get("limit"), 20, 200)
		fs, total, err := s.m.pg.ListFindingsPage(findingFilterFromQuery(q), page, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			out = append(out, findingFromDB(f, assets))
		}
		writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// Related-task findings are a live, read-only view. Provenance metadata lets
	// the task UI suppress mutation affordances while retaining stable ids.
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		for _, node := range nodes {
			node.SourceTaskID = source.Task.TaskID
			node.Inherited = true
		}
		sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
		if metaErr != nil {
			log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
		}
		var sourceAssetIDs []int64
		for _, item := range sourceMeta {
			sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
		}
		out = append(out, findingDTOsForOwner(
			i64s(source.Task.TaskID),
			source.Task.Description,
			nodes,
			sourceMeta,
			s.resolveAssetIDs(sourceAssetIDs),
		)...)
	}
	writeJSON(w, 200, out)
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.DBFinding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

// findingStats serves the whole-table aggregates (stat cards + vuln-class filter)
// for the paginated 发现 page.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.FindingStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	st.Distinct, err = s.m.pg.DistinctFindingStats("")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// getFinding returns one finding by its standalone-table id (DTO finding_id),
// with anchored assets resolved for display.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	// 保证「发现」详情页每个漏洞都有详细报告：无 LLM/未生成报告时使用确定性模板，
	// 并在 LLM 报告遗漏原始报文时补充 PoC。生成的模板报告回写一次，避免详情页
	// 一边显示完整报告、一边提示「报告待更新」。
	completed := report.CompleteFindingReport(f)
	if completed != f.Report && db.IsAutoReport(completed) {
		f.Report = completed
		if err := s.m.pg.SetFindingAutoReport(f.ID, completed); err != nil {
			log.Printf("[finding] 回写自动报告失败 #%d: %v", f.ID, err)
		} else {
			f.ReportEvidenceVersion = f.EvidenceVersion
		}
	} else {
		f.Report = completed
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	cid, err := s.m.pg.FindingCaseID(f.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cid > 0 {
		dto.CaseID = i64s(cid)
	}
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	writeJSON(w, 200, dto)
}

// findingExportExternal 过滤出对外报告允许出现的条目：已确认 / 已修复 / 已处理 / 风险接受。
// 未确认与已撤销（误报、重复、忽略）不在其中——「对外版只含已确认项」是这条导出的定义。
func findingExportExternal(fs []*db.DBFinding) ([]*db.DBFinding, int) {
	allow := map[string]bool{"confirmed": true, "fixed": true, "resolved": true, "risk_accepted": true}
	kept := make([]*db.DBFinding, 0, len(fs))
	excluded := 0
	for _, f := range fs {
		if allow[f.Status] {
			kept = append(kept, f)
		} else {
			excluded++
		}
	}
	return kept, excluded
}

// findingsExport 导出发现页的漏洞。
//
//	scope   = filtered（沿用页面筛选）| all（全部）| selected（勾选的 ids）
//	format  = md-single（整合一份 .md）| md-zip（一漏洞一 .md,打包 zip）
//	          | docx（分页 Word 报告）| html（分页打印版报告）| csv | json
//	ids     = 逗号分隔的 finding id（scope=selected 时必填）
//	筛选参数 severity/status/vulnclass/task_id/q/sort 与列表接口一致（scope=filtered 用）。
//
// 每次导出的文件同时落一份到工作区 reports/ 下，响应头 X-Workspace-Path 给出相对路径。
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")

	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// 空 filter = 不加任何条件。
	case "filtered", "":
		filter = findingFilterFromQuery(q)
	default:
		writeErr(w, 400, "bad scope: "+scope)
		return
	}

	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	var casePlan *findingCaseExportPlan
	if q.Get("mode") == "consolidated" {
		fs, casePlan, err = s.prepareFindingCaseExport(fs)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	stage, err := tmpstore.Make(s.m.dir, tmpstore.KindWork, "finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(stage)
	needsBodies := format == "md-zip" || format == "md-single" || format == "client-md" || format == "html" || format == "docx"
	if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, needsBodies); err != nil {
		evidenceError(w, err)
		return
	}
	if casePlan != nil {
		fs, err = s.consolidateFindingCaseExport(fs, casePlan, q.Get("include_originals") == "true")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if needsBodies {
		// 缺失的原始报文用已绑定的流量证据补齐（真实抓包字节，不合成）。
		hydrateFindingRawHTTP(fs, stage)
	}
	// 空报告用确定性模板兜底；已有报告中缺失原始 HTTP 报文时补到 POC。
	for _, f := range fs {
		f.Report = report.CompleteFindingReport(f)
	}
	// HTML/DOCX 报告内嵌取证截图（base64 PNG）；加载失败不阻断导出，仅告警。
	if format == "html" || format == "docx" {
		if err := s.attachFindingScreenshots(fs); err != nil {
			log.Printf("[export] 加载取证截图失败: %v", err)
		}
	}
	// 对外版只保留已确认的处置状态。未确认（pending/in_progress）与被证伪/重复/忽略的
	// 条目一律排除：交付件里写一条后来被证伪的漏洞，比少写一条的代价大得多。
	excluded := 0
	if q.Get("audience") == "external" {
		fs, excluded = findingExportExternal(fs)
		w.Header().Set("X-Findings-Excluded", strconv.Itoa(excluded))
	}
	now := time.Now()
	// 毫秒后缀避免同一秒内多次导出(例如两个漏扫任务接连导出)互相覆盖。
	// Go 的时间布局只有小数点后的 0 才会解析成毫秒。
	stamp := now.Format("20060102-150405.000")
	scopeLabel := exportScopeLabel(scope, len(fs))
	if sid, err := strconv.ParseInt(strings.TrimSpace(filter.ScanTaskID), 10, 64); err == nil && sid > 0 {
		if st, err := s.m.pg.GetScanTask(sid); err == nil && st != nil && strings.TrimSpace(st.Name) != "" {
			scopeLabel = fmt.Sprintf("%s（%d 条）", strings.TrimSpace(st.Name), len(fs))
		}
	}
	setDownload := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}
	announce := func(filename, rel string, err error) {
		if err != nil {
			log.Printf("[export] 报告保存到工作区失败 %s: %v", filename, err)
			return
		}
		w.Header().Set("X-Workspace-Path", rel)
	}

	switch format {
	case "client-md":
		// H1 客户交付版：确定性模板 + 中英双语标签 + 按资产分组的修复建议 +
		// 原始报文附录。只含已确认项由报告构造函数再过滤一次。
		assetNames := map[int64]string{}
		for id, a := range s.resolveFindingAssets(fs) {
			if a == nil {
				continue
			}
			switch {
			case strings.TrimSpace(a.URL) != "":
				assetNames[id] = a.URL
			case strings.TrimSpace(a.Domain) != "":
				assetNames[id] = a.Domain
			default:
				assetNames[id] = a.IP
			}
		}
		data := []byte(report.ClientMarkdown(report.ClientReportInput{
			Findings: fs, Assets: assetNames, GeneratedAt: now,
			ScopeNote: strings.TrimSpace(q.Get("scope_note")),
		}))
		name := "client-report-" + stamp + ".md"
		setDownload("text/markdown; charset=utf-8", name)
		rel, saveErr := s.saveWorkspaceExportBytes(name, data)
		announce(name, rel, saveErr)
		_, _ = w.Write(data)
	case "md-single":
		data := []byte(report.FindingsMarkdown(fs, now))
		name := "findings-" + stamp + ".md"
		setDownload("text/markdown; charset=utf-8", name)
		rel, saveErr := s.saveWorkspaceExportBytes(name, data)
		announce(name, rel, saveErr)
		_, _ = w.Write(data)
	case "html":
		// 正文按合并后的条目渲染（同一根因只占一节），分类表仍用合并前的原始
		// 列表统计，保留「共 N 条上报」的口径。
		data := report.FindingsHTML(report.CollapseForDelivery(fs), report.FindingsHTMLOptions{
			GeneratedAt: now, ScopeLabel: scopeLabel,
			POCMeta: s.findingPOCMetas(fs), TaxonomySource: fs,
		})
		name := "findings-" + stamp + ".html"
		setDownload("text/html; charset=utf-8", name)
		rel, saveErr := s.saveWorkspaceExportBytes(name, data)
		announce(name, rel, saveErr)
		_, _ = w.Write(data)
	case "docx":
		data, err := report.FindingsDOCX(report.CollapseForDelivery(fs), report.FindingsDOCXOptions{
			GeneratedAt: now, ScopeLabel: scopeLabel,
			POCMeta: s.findingPOCMetas(fs), TaxonomySource: fs,
		})
		if err != nil {
			writeErr(w, 500, "生成 DOCX 报告失败: "+err.Error())
			return
		}
		name := "findings-" + stamp + ".docx"
		setDownload("application/vnd.openxmlformats-officedocument.wordprocessingml.document", name)
		rel, saveErr := s.saveWorkspaceExportBytes(name, data)
		announce(name, rel, saveErr)
		_, _ = w.Write(data)
	case "md-zip":
		path := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZip(path, fs, stage, now); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(path)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		name := "findings-" + stamp + ".zip"
		setDownload("application/zip", name)
		rel, saveErr := s.saveWorkspaceExportFile(name, path)
		announce(name, rel, saveErr)
		http.ServeContent(w, r, "findings.zip", now, file)
	case "csv":
		data := report.FindingsCSV(fs)
		name := "findings-" + stamp + ".csv"
		setDownload("text/csv; charset=utf-8", name)
		rel, saveErr := s.saveWorkspaceExportBytes(name, data)
		announce(name, rel, saveErr)
		_, _ = w.Write(data)
	case "json":
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Snapshot.ReqHead = ""
				f.TrafficBindings[i].Snapshot.RespHead = ""
			}
			out = append(out, findingFromDB(f, assets))
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		name := "findings-" + stamp + ".json"
		setDownload("application/json; charset=utf-8", name)
		rel, saveErr := s.saveWorkspaceExportBytes(name, buf.Bytes())
		announce(name, rel, saveErr)
		_, _ = w.Write(buf.Bytes())
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

// exportScopeLabel names the export range shown on the report cover page.
func exportScopeLabel(scope string, n int) string {
	switch scope {
	case "all":
		return "全部发现"
	case "selected":
		return fmt.Sprintf("勾选的 %d 条发现", n)
	default:
		return fmt.Sprintf("筛选结果（%d 条）", n)
	}
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

// findingLineage returns the exploration sub-DAG from the task root to this
// finding's node — the finding node + all its ancestors + edges among them — so
// the detail page can show "how this finding was reached". Empty {nodes,edges}
// when the finding has no node/task (e.g. the originating task was deleted).
func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// patchFinding partially updates a finding: any subset of {status, severity}.
// The id is the standalone findings-table id (DTO finding_id). Severity edits are
// mirrored onto the originating exploration node so the per-task view stays in
// sync. Returns the updated finding DTO.
func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status    *string  `json:"status"`
		Severity  *string  `json:"severity"`
		Name      *string  `json:"name"`
		VulnClass *string  `json:"vulnclass"`
		CVSS      *float64 `json:"cvss"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.Status == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil && body.CVSS == nil {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass/cvss")
		return
	}
	if body.CVSS != nil {
		if *body.CVSS < 0 || *body.CVSS > 10 {
			writeErr(w, 400, "bad cvss: must be 0.0-10.0")
			return
		}
		if _, err := s.m.pg.SetFindingCVSS(id, *body.CVSS); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		_ = s.m.pg.RecordFindingReviewEvent(id, "cvss", "operator", "", "", fmt.Sprintf("%.1f", *body.CVSS))
	}
	if body.Status != nil {
		if !db.ValidFindingStatus(*body.Status) {
			writeErr(w, 400, "bad status: "+*body.Status)
			return
		}
		// 走带通知的版本：状态更新与「状态变更推送事件」在同一事务里落库，
		// 避免出现状态已改而推送事件丢失的窗口。事件登记失败不影响状态更新，
		// 所以只记日志、不向调用方报错。
		from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, *body.Status)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !found {
			writeErr(w, 404, "finding not found")
			return
		}
		if !notified && from != *body.Status {
			log.Printf("[notify] 状态变更事件未登记 finding=%d %s→%s（状态已更新）", id, from, *body.Status)
		}
		_ = s.m.pg.RecordFindingReviewEvent(id, "status", "operator", "", from, *body.Status)
	}
	if body.Severity != nil {
		if !db.ValidSeverity(*body.Severity) {
			writeErr(w, 400, "bad severity: "+*body.Severity)
			return
		}
		n, err := s.m.pg.SetFindingSeverity(id, *body.Severity)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
		_ = s.m.pg.RecordFindingReviewEvent(id, "severity", "operator", "", "", *body.Severity)
	}
	if body.Name != nil {
		n, err := s.m.pg.SetFindingName(id, strings.TrimSpace(*body.Name))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
		_ = s.m.pg.RecordFindingReviewEvent(id, "name", "operator", "", "", strings.TrimSpace(*body.Name))
	}
	if body.VulnClass != nil {
		n, err := s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*body.VulnClass))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
		_ = s.m.pg.RecordFindingReviewEvent(id, "vulnclass", "operator", "", "", strings.TrimSpace(*body.VulnClass))
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, findingFromDB(f, s.resolveAssetIDs(f.AssetIDs)))
}

// listFindingReviewEvents returns a finding's operator review timeline.
func (s *Server) listFindingReviewEvents(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	events, err := s.m.pg.ListFindingReviewEvents(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

// listFindingScreenshots returns a finding's evidence screenshots (data omitted).
func (s *Server) listFindingScreenshots(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	withData := r.URL.Query().Get("with_data") == "1"
	shots, err := s.m.pg.ListFindingScreenshots(id, withData)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if withData {
		s.fillShotData(shots)
	}
	writeJSON(w, 200, map[string]any{"screenshots": shots})
}

// addFindingScreenshot attaches a base64 PNG evidence screenshot to a finding.
func (s *Server) addFindingScreenshot(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Caption string `json:"caption"`
		Data    string `json:"data"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(body.Data) == "" {
		writeErr(w, 400, "data 不能为空（base64 PNG）")
		return
	}
	if len(body.Data) > 8<<20 {
		writeErr(w, 400, "截图过大（上限 8MB base64）")
		return
	}
	png, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body.Data))
	if err != nil {
		writeErr(w, 400, "data 不是合法的 base64 PNG")
		return
	}
	if !bytes.HasPrefix(png, []byte("\x89PNG\r\n\x1a\n")) {
		writeErr(w, 400, "data 不是 PNG 图片")
		return
	}
	sid, err := s.saveFindingScreenshot(id, body.Caption, png)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": sid})
}

// saveFindingScreenshot 把 PNG 写进 blob 并登记（D4）。库只留 hash + size，
// 不再把 base64 塞进 bytea：列表页不该为了显示标题就把整张图读进内存。
func (s *Server) saveFindingScreenshot(findingID int64, caption string, png []byte) (int64, error) {
	if s.m.blobs == nil {
		return s.m.pg.AddFindingScreenshotLegacy(findingID, caption, base64.StdEncoding.EncodeToString(png))
	}
	obj, err := s.m.blobs.Put(png, "image/png")
	if err != nil {
		return 0, err
	}
	id, err := s.m.pg.AddFindingScreenshotRef(findingID, caption, obj.Hash, obj.Size)
	if err != nil {
		_ = s.m.blobs.Release(obj.Hash)
		return 0, err
	}
	return id, nil
}

// fillShotData 给 blob 行补上 base64 字节（存量行本来就带 data，原样保留）。
// 读不到字节时只记日志并跳过这一张：一张图缺失不该让整页 500。
func (s *Server) fillShotData(shots []db.FindingScreenshot) {
	if s.m.blobs == nil {
		return
	}
	for i := range shots {
		if shots[i].BlobHash == "" || shots[i].Data != "" {
			continue
		}
		rc, _, err := s.m.blobs.Open(shots[i].BlobHash)
		if err != nil {
			log.Printf("[evidence] 截图字节缺失（id=%d hash=%s）: %v", shots[i].ID, shots[i].BlobHash, err)
			continue
		}
		data, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr != nil {
			log.Printf("[evidence] 读取截图失败（id=%d）: %v", shots[i].ID, rerr)
			continue
		}
		shots[i].Data = base64.StdEncoding.EncodeToString(data)
	}
}

// attachFindingScreenshots bulk-loads evidence screenshots (base64 PNG) for a
// batch of findings and fills DBFinding.Screenshots, so the HTML/DOCX report
// can inline them. A missing screenshot for any single finding is a no-op;
// a load failure is logged by the caller rather than aborting the export.
func (s *Server) attachFindingScreenshots(fs []*db.DBFinding) error {
	if len(fs) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	byID, err := s.m.pg.ListFindingScreenshotsForFindings(ids)
	if err != nil {
		return err
	}
	for fid := range byID {
		s.fillShotData(byID[fid])
	}
	for _, f := range fs {
		if shots, ok := byID[f.ID]; ok {
			f.Screenshots = orderFindingScreenshots(shots)
		}
	}
	return nil
}

// orderFindingScreenshots puts evidence in reading order and drops exact
// duplicates: 报文取证（面板）→ 页面取证 → 人工上传。同一张图（字节相同）只留
// 一次——重复补拍不该让报告里出现两张一模一样的图。
func orderFindingScreenshots(shots []db.FindingScreenshot) []db.FindingScreenshot {
	rank := func(caption string) int {
		c := strings.TrimSpace(caption)
		switch {
		case strings.HasPrefix(c, "自动取证"), strings.Contains(c, "报文取证"):
			return 0
		case strings.HasPrefix(c, "页面取证"):
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(shots, func(i, j int) bool { return rank(shots[i].Caption) < rank(shots[j].Caption) })
	seen := make(map[string]struct{}, len(shots))
	out := make([]db.FindingScreenshot, 0, len(shots))
	for _, s := range shots {
		if s.Data != "" {
			if _, dup := seen[s.Data]; dup {
				continue
			}
			seen[s.Data] = struct{}{}
		}
		out = append(out, s)
	}
	return out
}

// deleteFinding removes a finding (findings row + originating exploration node).
// id is the standalone findings-table id (DTO finding_id).
func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	// 删前收集截图 blob_hash：截图行会随 finding 被 CASCADE 清掉，但 blob 字节
	// 还得显式 Release 才能把 ref_count 降下去、归零回收（F 核对表第 10 项）。
	var shotHashes []string
	if s.m.blobs != nil {
		if hs, herr := s.m.pg.FindingScreenshotBlobHashes([]int64{id}); herr == nil {
			shotHashes = hs
		}
	}
	n, err := s.m.pg.DeleteFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	for _, h := range shotHashes {
		_ = s.m.blobs.Release(h)
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

// maxFindingDeleteBatch caps one batch request so a mistaken "select everything"
// cannot lock a huge slice of the findings table in a single transaction.
const maxFindingDeleteBatch = 500

// findingIDs 返回当前筛选条件下所有匹配的 finding id（上限 maxFindingDeleteBatch），
// 供前端「全选所有」后批量删除使用。
func (s *Server) findingIDs(w http.ResponseWriter, r *http.Request) {
	store := s.pg(w)
	if store == nil {
		return
	}
	ids, err := store.ListFindingIDs(findingFilterFromQuery(r.URL.Query()), maxFindingDeleteBatch)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ids": ids, "count": len(ids)})
}

// deleteFindingsBatch removes the listed findings in one transaction. ids are the
// standalone findings-table ids (DTO finding_id), the same handles the single
// delete route takes.
func (s *Server) deleteFindingsBatch(w http.ResponseWriter, r *http.Request) {
	store := s.pg(w)
	if store == nil {
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	ids, err := normalizeFindingIDs(req.IDs)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var shotHashes []string
	if s.m.blobs != nil {
		if hs, herr := store.FindingScreenshotBlobHashes(ids); herr == nil {
			shotHashes = hs
		}
	}
	deleted, err := store.DeleteFindings(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, h := range shotHashes {
		_ = s.m.blobs.Release(h)
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted, "requested": len(ids)})
}

func normalizeFindingIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, errors.New("ids 不能为空")
	}
	if len(ids) > maxFindingDeleteBatch {
		return nil, fmt.Errorf("一次最多删除 %d 条漏洞", maxFindingDeleteBatch)
	}
	out := make([]int64, 0, len(ids))
	seen := make(map[int64]bool, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("漏洞 id %d 无效", id)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		// Back-compat: bare list shape when the task can't be resolved.
		writeJSON(w, 200, []any{})
		return
	}
	q := r.URL.Query()
	limit := min(atoiDefault(q.Get("limit"), 300), 500)
	// No paging params → preserve the legacy bare-array response so existing callers
	// (and the poll) keep working unchanged.
	if q.Get("before") == "" && q.Get("page") == "" {
		in, err := t.Store.ListByKind(db.KindIntent, limit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", t.ID, limit, err)
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, taskNodeDTOs(in))
		return
	}
	// Paged form: ?before=<id> (or ?page as a marker) → {items, has_more} so the
	// worker session list can reach past the old fixed 300 boundary on scroll. It
	// also includes immutable intent results from directly related tasks; those
	// rows never participate in this task's frontier or claim path.
	before := int64(atoiDefault(q.Get("before"), 0))
	in, hasMore, err := taskIntentHistoryPage(t.Store, before, limit, false, 0)
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", t.ID, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		items, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, limit, true, source.Task.TaskID)
		if sourceErr != nil {
			writeErr(w, 500, sourceErr.Error())
			return
		}
		in = append(in, items...)
		hasMore = hasMore || sourceMore
	}
	sort.Slice(in, func(i, j int) bool { return in[i].ID > in[j].ID })
	if len(in) > limit {
		in = in[:limit]
		hasMore = true
	}
	writeJSON(w, 200, map[string]any{"items": taskNodeDTOs(in), "has_more": hasMore})
}

func inheritedIntentResult(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// inheritedGraphSnapshot exposes immutable source-task history without leaking
// work that is still open or running. Edges are filtered with the nodes so the
// response cannot contain dangling ids that reveal hidden live intent topology.
func inheritedGraphSnapshot(nodes []*db.Node, edges []db.Edge, sourceTaskID int64) ([]*db.Node, []db.Edge) {
	visible := make(map[int64]struct{}, len(nodes))
	filteredNodes := make([]*db.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || (node.Kind == db.KindIntent && !inheritedIntentResult(node.State)) {
			continue
		}
		node.SourceTaskID = sourceTaskID
		node.Inherited = true
		visible[node.ID] = struct{}{}
		filteredNodes = append(filteredNodes, node)
	}
	filteredEdges := make([]db.Edge, 0, len(edges))
	for _, edge := range edges {
		if _, ok := visible[edge.From]; !ok {
			continue
		}
		if _, ok := visible[edge.To]; !ok {
			continue
		}
		filteredEdges = append(filteredEdges, edge)
	}
	return filteredNodes, filteredEdges
}

// taskIntentHistoryPage returns one newest-first page for an exploration.
// A source may have many open/running intents, so keep paging until enough
// historical results are collected instead of leaking its frontier into the UI.
func taskIntentHistoryPage(store *db.ExplorationStore, before int64, limit int, inherited bool, sourceTaskID int64) ([]*db.Node, bool, error) {
	if !inherited {
		return store.ListByKindPage(db.KindIntent, before, limit)
	}
	batch := max(limit, 300)
	cursor := before
	out := make([]*db.Node, 0, limit+1)
	for {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil {
			return nil, false, err
		}
		for _, node := range page {
			if !inheritedIntentResult(node.State) {
				continue
			}
			node.SourceTaskID = sourceTaskID
			node.Inherited = true
			out = append(out, node)
			if len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if !more || len(page) == 0 {
			return out, false, nil
		}
		cursor = page[len(page)-1].ID
	}
}

// explorationGraph returns the whole exploration chain (task graph) as nodes+edges.
func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	nodes, err := t.Store.Nodes(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	edges, err := t.Store.Edges(5000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if nodeErr != nil {
			writeErr(w, 500, nodeErr.Error())
			return
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if edgeErr != nil {
			writeErr(w, 500, edgeErr.Error())
			return
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes = append(nodes, sourceNodes...)
		edges = append(edges, sourceEdges...)
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// explorationNodes serves the 播报板: this task's own exploration nodes as a
// paged time series (newest first unless ?order=asc), filterable by kind/state
// and a payload substring. Inherited nodes are deliberately out of scope — the
// board reports what this task is doing right now, and paging across the source
// tasks' stores would make the cursor meaningless.
// Response also carries the edges touching the page plus the neighbour nodes
// they point at, so each row can state where it came from and what it produced.
func (s *Server) explorationNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "total": 0, "page": page, "size": size,
			"edges": []any{}, "refs": map[string]any{},
		})
		return
	}
	filter := db.NodeFilter{
		Kinds:  csvValues(q.Get("kind")),
		States: csvValues(q.Get("state")),
		Query:  q.Get("q"),
		Asc:    q.Get("order") == "asc",
	}
	nodes, total, err := t.Store.NodesPage(filter, page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(nodes))
	onPage := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
		onPage[n.ID] = true
	}
	edges, err := t.Store.EdgesTouching(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	neighbourSet := map[int64]bool{}
	for _, e := range edges {
		if !onPage[e.From] {
			neighbourSet[e.From] = true
		}
		if !onPage[e.To] {
			neighbourSet[e.To] = true
		}
	}
	neighbourIDs := make([]int64, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := t.Store.NodesByIDs(neighbourIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, n := range neighbours {
		refs[i64s(n.ID)] = taskNodeDTO(n)
	}
	writeJSON(w, 200, map[string]any{
		"items":  taskNodeDTOs(nodes),
		"total":  total,
		"page":   page,
		"size":   size,
		"edges":  edgeDTOs(edges),
		"refs":   refs,
		"assets": s.nodeAnchoredAssets(t, append(ids, neighbourIDs...)),
	})
}

// nodeAnchoredAssets resolves the exploration_anchors of the given nodes into
// display-ready asset labels, keyed by node id. Anchors are provenance decoration
// for the 播报板 — a failure here must not cost the caller its page, so errors are
// logged and degrade to "no assets".
func (s *Server) nodeAnchoredAssets(t *Task, nodeIDs []int64) map[string][]FindingAssetDTO {
	out := map[string][]FindingAssetDTO{}
	anchors, err := t.Store.NodeAssets(nodeIDs)
	if err != nil {
		log.Printf("[broadcast] node assets: %v", err)
		return out
	}
	var flat []int64
	for _, ids := range anchors {
		flat = append(flat, ids...)
	}
	assets := s.resolveAssetIDs(flat)
	for nodeID, ids := range anchors {
		if dtos := findingAssetDTOs(ids, assets); len(dtos) > 0 {
			out[i64s(nodeID)] = dtos
		}
	}
	return out
}

// csvValues splits a comma-separated query parameter, dropping empty entries.
func csvValues(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// activity returns the worker execution step log (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	if intentPtr != nil {
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	} else {
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", t.ID, since, limit, intentPtr, err)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// activityLatest returns the newest platform-wide activity across all tasks
// (kind='usage' accounting rows excluded), newest first. Powers the dashboard
// activity stream, which previously read only the active task's oldest 30 rows.
func (s *Server) activityLatest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 30)
	since := int64(atoiDefault(q.Get("since"), 0))
	items, cursor, err := pg.GlobalActivityLatest(since, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type latestActivityDTO struct {
		ActivityDTO
		TaskID   string `json:"task_id,omitempty"`
		TaskName string `json:"task_name,omitempty"`
	}
	out := make([]latestActivityDTO, 0, len(items))
	for _, it := range items {
		dto := activityDTO(it.Activity)
		d := latestActivityDTO{ActivityDTO: dto}
		if it.TaskID > 0 {
			d.TaskID = i64s(it.TaskID)
		}
		d.TaskName = it.TaskName
		out = append(out, d)
	}
	writeJSON(w, 200, map[string]any{"items": out, "cursor": cursor})
}

// parseActivitySession maps a stable session key (main | plan | intent:<ID>) to a
// DB session filter. Goal Agent + Planner both live under worker="planner" (the
// single Plan session); a Worker session is one intent, keyed by its node id.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; caller resolves MainSeg via the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore resolves a worker session against the current task and
// its direct sources. Planner/main always stay local; inherited intent sessions
// are immutable history and use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (*db.ExplorationStore, int64, error) {
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

// activityHistory serves one reverse-paginated page of a session's activity history.
// The latest page (no ?before) opens a session; ?before=<id> pulls the older page on
// scroll-up. snapshot_cursor is the TASK-level max id at query time — the client uses
// it to open the single task SSE at since=snapshot_cursor so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap and no overlap.
func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil { // bare "main" → the current segment
		seg, err := t.Store.CurrentMainSeg()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		filter.MainSeg = &seg
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	limit := min(atoiDefault(q.Get("limit"), 200), 500) // cap so one request can't pull an unbounded slice
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	// The browser tails only this task's broadcaster. Keep the SSE join cursor
	// local even when the opened worker transcript comes from a related task.
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", t.ID, sess, err)
		writeErr(w, 500, err.Error())
		return
	}
	var items []db.Activity
	var hasMore bool
	if sourceTaskID > 0 {
		// Source sessions are readable only while the intent remains terminal. The
		// DB query also removes model reasoning/accounting rows from inherited data.
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, limit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", t.ID, sess, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	if sourceTaskID > 0 {
		for i := range items {
			items[i].SourceTaskID = sourceTaskID
			items[i].Inherited = true
		}
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	})
}

// tokenStats returns per-worker token usage (input/output/cache read/write) for a
// task — main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sessions, err := t.Store.TokenStatsBySession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := t.Store.TokenTotal() // whole-task total (all agents)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": tokenTotalDTO(total)})
}

// tokenDailyStats returns global token consumption aggregated by calendar day
// (UTC) across all tasks for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	writeJSON(w, 200, buckets)
}

// conversationTokens returns per-conversation token summaries so the dashboard can
// merge chat (conversation) usage into its per-profile / daily token stats — which
// otherwise count only task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	if limit > 500 {
		limit = 500
	}
	// If no before given, return the most recent DB rows (mirrors ring restore).
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  r.Text,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := logSink.subscribe()
	defer unsub()
	send := func(l LogLine) {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	lines, cursor := logSink.recent(since, 1000)
	for _, l := range lines {
		send(l)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			send(l)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	// Cursor precedence: the browser's automatic reconnect sends Last-Event-ID (the
	// last id it received) — trust it over the query so an auto-reconnect resumes
	// exactly where it dropped. A fresh/manual connect has no header and passes
	// since=<snapshot_cursor> from the history page instead.
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering

	// Subscribe BEFORE replaying history so events in between aren't lost; dedup the
	// overlap by skipping channel events whose id was already replayed.
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()

	// Emit a standard SSE id: line so the browser echoes it as Last-Event-ID on
	// auto-reconnect (see cursor precedence above).
	sendSSE := func(a db.Activity) {
		b, _ := json.Marshal(activityDTO(a))
		fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b)
		flusher.Flush()
	}

	// Compensate the DB backlog after `since` in batches until caught up. This is the
	// gap between the history snapshot and the live tail — NOT the first-page history
	// (that's the /activity/history endpoint). A long task can have far more than one
	// batch, so loop instead of a single fixed read; on a query error log it and close
	// so the client reconnects and retries from its last id (broadcast is lossy — the
	// DB is the source of truth). The Broadcaster keeps buffering live events meanwhile;
	// the id<=since skip below drops any that this replay already covered.
	const replayBatch = 500
	for {
		items, cursor, err := t.Store.ActivityList(intentPtr, since, replayBatch)
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%d: %v", t.ID, since, err)
			return
		}
		for _, a := range items {
			sendSSE(a)
		}
		if cursor > since {
			since = cursor
		}
		if len(items) < replayBatch {
			break
		}
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // scoped session: only this intent's steps
			}
			since = a.ID
			sendSSE(a)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := taskActivityDetail(t, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// taskActivityDetail keeps the legacy local-task behavior (including thinking
// rows), while inherited details are restricted to terminal worker intents.
// This prevents a guessed global activity id from exposing source planner/main
// or in-flight transcripts.
func taskActivityDetail(t *Task, seq int64) (string, error) {
	return t.Store.ActivityDetailWithSources(seq)
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	ex, matched, _ := tr.Page(traffic.PageQuery{
		Host:    q.Get("host"),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort:    q.Get("sort"),
		Order:   q.Get("order"),
	}, page, size)
	count, _ := tr.Count() // global total, for the stat card
	writeJSON(w, 200, map[string]any{
		"enabled":   s.m.TrafficEnabled(), // reflect the capture toggle
		"proxy":     s.m.ProxyAddr(),
		"count":     count,   // total recorded (unfiltered)
		"total":     matched, // rows matching the current filter (for pagination)
		"page":      page,
		"size":      size,
		"exchanges": trafficDTOs(ex),
	})
}

// getTrafficHosts returns distinct recorded hosts with counts, for the page's
// target picker (pick a host → filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// deleteTraffic removes recorded traffic for every host containing the query's
// host substring (the page's host filter is substring-based, so what you
// filtered is what gets deleted): index rows + each host's file tree, then
// garbage-collects blobs no remaining exchange references. Empty host → 400.
// Returns the number of exchanges deleted.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts removes traffic for a set of EXACT hosts (JSON body
// {"hosts": [...]}) — the batch path for the page's multi-select delete. Exact
// match, so picking "api.example.com" never sweeps "api.example.com.cn".
// Returns the number of exchanges deleted.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic purges every recorded exchange, then compacts the index so
// the space is actually returned to the filesystem — an emptied index is the one
// moment a full rewrite is cheap. Evidence already bound to a finding lives in
// the evidence store and is deliberately left alone. Returns the number of
// exchanges deleted and the bytes of index reclaimed.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, trafficDetailWithBase64(req, resp))
}

// getTrafficBlob streams one oversized body by its sha256. Bodies past the inline
// threshold are not carried by the exchange endpoint — it returns a preview plus
// an "@blob sha256:<hash>" pointer — so this is how the UI fetches them whole.
// Streamed rather than buffered: these are the bodies too large to hold in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] 下载 blob %s 中断：%v", hash, err)
	}
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, proxy := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if !concOn {
		concLimit = defaultConcurrencyLimit // 关闭时回显一个合理默认值给 UI
	}
	// 动态口径（一个存活 LLM 供一个任务）：limit=0 是真实状态（所有 LLM 都失效，
	// 全部排队），必须如实回显，不能像关闭那样盖成默认值。
	concLive := s.liveLLMStats()
	tunnelOn, tunnelTaskLimit, tunnelReqLimit, tunnelAnyProxy := s.tunnelSettings()
	return map[string]any{
		"traffic_capture":           s.m.TrafficEnabled(),
		"traffic_retention_hours":   s.trafficRetentionHours(), // 流量保留期（小时，默认 24；证据流量不清理）
		"agent_traffic_binding":     s.m.pg.GetBool(settingAgentTrafficBinding, true),
		"task_intelligence_enabled": s.m.pg.GetBool(db.SettingTaskIntelligence, false),
		db.SettingCredentialAgent:   s.m.pg.GetBool(db.SettingCredentialAgent, false),
		db.SettingCredentialTraffic: s.m.pg.GetBool(db.SettingCredentialAgent, false) && s.m.pg.GetBool(db.SettingCredentialTraffic, false),
		"llm_record":                s.m.LLMRecordEnabled(),
		// 自动标题（默认关）：会话/任务建好后用一次 LLM 调用起个可读名字。
		db.SettingTaskAutoTitle: s.m.pg.GetBool(db.SettingTaskAutoTitle, false),
		db.SettingChatAutoTitle: s.m.pg.GetBool(db.SettingChatAutoTitle, false),
		"web_search_enabled":    on,
		"web_search_backend":    backend,
		"brave_key_set":         strings.TrimSpace(braveKey) != "",
		"tavily_key_set":        strings.TrimSpace(tavilyKey) != "",
		"web_search_proxy":      proxy,             // 独立出口代理(http/https/socks5)，空=直连
		"global_proxy":          s.m.GlobalProxy(), // 全局出口代理(http/https/socks5)，所有目标流量走它，空=直连
		// P1 操作端反溯源：操作会话独立代理链 + 会话隔离 + 审计引用。
		"operation_proxy_chain":      s.m.OperationProxyChain(),      // 操作会话代理链，空=直连
		"operator_session_isolation": s.m.OperatorSessionIsolation(), // 操作会话与任务执行环境隔离，默认开
		"audit_authorization_ref":    s.m.AuditAuthorizationRef(),    // 审计导出引用的授权书编号
		// P8 被动线索入口（默认关）：CT 日志 / DNS 历史，域名走固定 API。
		"passive_leads_enabled":    s.m.PassiveLeadsEnabled(),
		"python_interpreter":       strings.TrimSpace(pyStored),      // 用户/自动设的值(空=用运行时检测)
		"workers":                  s.m.Workers(),                    // 并发工作 agent 数(默认3)；对之后启动的任务生效
		"task_concurrency_enabled": concOn,                           // 任务并发上限开关(默认开)
		"task_concurrency_limit":   concLimit,                        // 当前生效上限：存活 LLM × 1
		"task_concurrency_live":    concLive,                         // 存活 LLM 明细(数量/容量/冷却中)
		"scan_concurrency_limit":   s.scanMgr.scanConcurrencyLimit(), // 扫描专用并发上限(默认 8，不占 LLM 任务槽)
		"poc_run_concurrency":      s.pocRunConcurrency(),            // 纯 POC 漏扫队列并发(默认 4，目标不设上限)
		"tasks_per_llm":            s.tasksPerLLMDefault(),           // 每个存活 LLM 供几个任务(默认 1)
		"llm_task_capacity":        s.profileTaskCapacities(),        // 按配置覆盖的容量表 {"<profile_id>": n}
		// 隧道/代理并发预算(F6)：同一条隧道上同时允许几个重任务，以及隧道内单次运行的
		// 并发上限。默认开——一条 chisel/ssh 通道被 200 个并发拨号塞爆之后，报出来的
		// 「端口不开 / POC 不命中」已经不是目标的结论，而是通道的结论。
		"tunnel_concurrency_enabled":       tunnelOn,
		"tunnel_concurrency_limit":         tunnelTaskLimit,
		"tunnel_request_concurrency_limit": tunnelReqLimit,
		"tunnel_budget_any_proxy":          tunnelAnyProxy,
		"tunnel_busy":                      s.tunnels.snapshot(), // 现在哪条隧道上占了几个名额
		// LLM 轮询(故障转移)。默认关；开启后走全局激活配置的 agent 在当前配置不可用时
		// 自动切到下一个配置。bind_fallback 仅在轮询开启时有意义(默认关)。
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// 动态 LLM 池全局配置（不设默认、按质量自动排序/分配）。
		"llm_pool_auto_probe":         s.m.pg.GetBool(settingLLMPoolAutoProbe, true),
		"llm_pool_auto_assign":        s.m.pg.GetBool(settingLLMPoolAutoAssign, true),
		"llm_pool_probe_interval_sec": int(s.llmPoolConfig().ProbeEvery / time.Second),
		"llm_pool_quality_window_min": int(s.llmPoolConfig().Window / time.Minute),
		// 操作约束注入范围(默认都开):把本任务的 allow/deny 约束拼进对应 agent 的系统提示。
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent 由 noa
		// 接管上下文压缩,取代内置 compaction;每 run 读一次,对之后启动的 run 生效。
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// 漏洞 IM 推送的全局项。渠道本身是独立资源，走 /api/notify/* 管理；
		// 这里只放「作用于全部渠道」的三项。
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		// 确定性目标防护(范围/资产拦截)的运行时模式；敏感信息外防始终开启。
		"guard_enforcement": s.guardEnforcement(),
		// ICP 备案资产测绘：点选验证码外部 OCR 服务地址(空=未配置,备案查询会明确报错)。
		"icp_ocr_url": icpOCRURL(s.m.pg),
	}
}

// guardEnforcement returns the effective deterministic-guard mode for the API.
func (s *Server) guardEnforcement() string {
	if s == nil || s.m == nil || s.m.guardPolicy == nil {
		return "strict"
	}
	return s.m.guardPolicy.Mode()
}

// notifyPublicBaseURL 读推送回链用的外部地址。
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin 读汇总周期（分钟），非法或未配置时回落到默认值。
// 回显默认值而不是空串，UI 才能把当前生效值填进输入框。
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "未检测到 python(python3/python 均不在 PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture      *bool `json:"traffic_capture"`
		TrafficRetention    *int  `json:"traffic_retention_hours"` // 流量保留期（小时，1–8760，默认 24）
		AgentTrafficBinding *bool `json:"agent_traffic_binding"`
		TaskIntelligence    *bool `json:"task_intelligence_enabled"`
		CredentialAgent     *bool `json:"credential_agent_enabled"`
		CredentialTraffic   *bool `json:"credential_traffic_binding"`
		LLMRecord           *bool `json:"llm_record"` // LLM 录制开关（默认关）；即时生效，无需重建 agent
		// 自动标题开关（默认关）：会话标题、任务名称各一个，保存即生效。
		TaskAutoTitle *bool `json:"task_auto_title_enabled"`
		ChatAutoTitle *bool `json:"chat_auto_title_enabled"`
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		WebSearchProxy   *string `json:"web_search_proxy"` // 独立出口代理(http/https/socks5)；null=不改，""=清空
		GlobalProxy      *string `json:"global_proxy"`     // 全局出口代理(http/https/socks5)；null=不改，""=清空(直连)
		// P1 操作端反溯源。OperationProxyChain 沿用 null=不改/""=清空语义。
		OperationProxyChain      *string `json:"operation_proxy_chain"`
		OperatorSessionIsolation *bool   `json:"operator_session_isolation"`
		AuditAuthorizationRef    *string `json:"audit_authorization_ref"`
		PassiveLeadsEnabled      *bool   `json:"passive_leads_enabled"` // P8：被动线索默认关
		PythonInterp             *string `json:"python_interpreter"`    // 自定义脚本工具的 python 解释器路径
		Workers                  *int    `json:"workers"`               // 并发工作 agent 数(>0)；对之后启动的任务生效
		// 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		ScanConcurrency    *int  `json:"scan_concurrency_limit"`
		PocRunConcurrency  *int  `json:"poc_run_concurrency"` // 纯 POC 漏扫队列并发（默认 4）
		TasksPerLLM        *int  `json:"tasks_per_llm"`       // 每个存活 LLM 供几个任务（默认 1，1–16）
		// 按配置覆盖的容量表：{"12":4,"14":4}；缺省或非法项回落 tasks_per_llm。
		LLMTaskCapacity map[string]int `json:"llm_task_capacity"`
		// 隧道/代理并发预算(F6)：同一条隧道上同时允许几个重任务、隧道内单次运行的并发上限。
		// 超限的任务留在队列里等待并写明原因，不失败。
		TunnelConcurrencyEnabled *bool `json:"tunnel_concurrency_enabled"`
		TunnelTaskLimit          *int  `json:"tunnel_concurrency_limit"`
		TunnelRequestLimit       *int  `json:"tunnel_request_concurrency_limit"`
		TunnelBudgetForAnyProxy  *bool `json:"tunnel_budget_any_proxy"`
		// LLM 轮询(故障转移)开关 + 「绑定配置失败也兜底回轮询链」开关。两者都需要
		// 重建 provider 链才生效，走下面的 changed → applyLLM 路径。
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// 动态池全局配置：自动探测 / 自动分配 / 周期 / 质量窗口。
		LLMPoolAutoProbe        *bool `json:"llm_pool_auto_probe"`
		LLMPoolAutoAssign       *bool `json:"llm_pool_auto_assign"`
		LLMPoolProbeIntervalSec *int  `json:"llm_pool_probe_interval_sec"`
		LLMPoolQualityWindowMin *int  `json:"llm_pool_quality_window_min"`
		// 操作约束注入范围开关(默认都开);即时生效(planner/worker 每轮读),无需重建 agent。
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// 实验功能:noa 上下文压缩开关(默认关);每 run 读,对之后启动的 run 生效,无需重建 agent。
		NoaCompaction *bool `json:"noa_compaction"`
		// 漏洞 IM 推送的全局项。三者都由投递引擎每轮读一次，改完即时生效，
		// 不需要重建 agent 或重启。
		NotifyEnabled    *bool   `json:"notify_enabled"`
		NotifyBaseURL    *string `json:"notify_public_base_url"`
		NotifyDigestMins *int    `json:"notify_digest_interval_min"`
		// 运行时目标防护模式:off|warn|strict。每 5 秒重新读取，无需重建 agent。
		GuardEnforcement *string `json:"guard_enforcement"`
		// ICP 备案查询的点选验证码外部 OCR 服务地址；null=不改，""=清空。
		ICPOCRURL *string `json:"icp_ocr_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TrafficRetention != nil {
		n := *req.TrafficRetention
		if n < minTrafficRetentionHours || n > maxTrafficRetentionHours {
			writeErr(w, 400, "traffic_retention_hours 需在 1–8760 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingTrafficRetentionHours, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ICPOCRURL != nil {
		v := strings.TrimSpace(*req.ICPOCRURL)
		if v != "" {
			if u, err := url.Parse(v); err != nil || u.Scheme == "" || u.Host == "" {
				writeErr(w, 400, "icp_ocr_url 必须是形如 http://host:port/ocr 的服务地址")
				return
			}
		}
		if err := s.m.pg.SetSetting(settingICPOCRURL, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.GuardEnforcement != nil {
		mode := normalizeGuardMode(*req.GuardEnforcement, "")
		if mode == "" {
			writeErr(w, 400, "guard_enforcement 必须是 off、warn 或 strict")
			return
		}
		if err := s.m.pg.SetSetting(settingGuardEnforcement, mode); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NoaCompaction != nil {
		// 每 run 读的解析器,切换即时对之后启动的 run 生效,无需 applyLLM 重建。
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// 推送全局项:投递引擎每轮重新读取,所以即时生效、无需重启。
	if req.NotifyEnabled != nil {
		if err := s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyBaseURL != nil {
		// 统一裁掉尾部斜杠:回链拼接用的是 fmt.Sprintf("%s/function/..."),
		// 留着尾部斜杠会产出 "//function/..." 这种双斜杠路径。
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "回链地址需以 http:// 或 https:// 开头")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyDigestMins != nil {
		// 下限 1 分钟:更短的周期等于实时推送,那样应该直接把渠道改成 realtime 模式。
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "汇总周期需在 1 到 1440 分钟之间")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.ScanConcurrency != nil {
		n := *req.ScanConcurrency
		if n < 1 || n > 32 {
			writeErr(w, 400, "scan_concurrency_limit 需在 1–32 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingScanConcurrency, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if s.scanMgr != nil {
			s.scanMgr.wakeup()
		}
	}

	if req.PocRunConcurrency != nil {
		n := *req.PocRunConcurrency
		if n < 1 || n > 32 {
			writeErr(w, 400, "poc_run_concurrency 需在 1–32 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingPocRunConcurrency, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if s.scanMgr != nil {
			s.scanMgr.wakeup()
		}
	}

	if req.TasksPerLLM != nil {
		n := *req.TasksPerLLM
		if n < 1 || n > maxTasksPerLiveLLM {
			writeErr(w, 400, "tasks_per_llm 需在 1–16 之间")
			return
		}
		if err := s.m.pg.SetSetting(settingTasksPerLLM, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}

	if req.LLMTaskCapacity != nil {
		// 只接受正整数；非法项直接拒绝而不是静默丢弃——容量口径被悄悄改小，
		// 表现是「任务莫名排队」，比一次 400 难查得多。
		clean := map[string]int{}
		for k, v := range req.LLMTaskCapacity {
			id, err := strconv.ParseInt(strings.TrimSpace(k), 10, 64)
			if err != nil || id <= 0 || v < 1 || v > maxTasksPerLiveLLM {
				writeErr(w, 400, "llm_task_capacity 需为 {\"<配置ID>\": 1..16}")
				return
			}
			clean[strconv.FormatInt(id, 10)] = v
		}
		raw, _ := json.Marshal(clean)
		if err := s.m.pg.SetSetting(settingLLMTaskCapacity, string(raw)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}

	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// 部分 PUT:未给的字段用当前值兜底,避免只改一个把另一个重置。
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// 立即协调一次:关闭时放行全部排队,调高上限时补位启动,不必等下一个 tick。
		go s.reconcileConcurrency()
	}
	if req.TunnelConcurrencyEnabled != nil || req.TunnelTaskLimit != nil ||
		req.TunnelRequestLimit != nil || req.TunnelBudgetForAnyProxy != nil {
		if err := s.SetTunnelConcurrency(req.TunnelConcurrencyEnabled, req.TunnelTaskLimit,
			req.TunnelRequestLimit, req.TunnelBudgetForAnyProxy); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecord != nil {
		// 录制器每次调用读取该标志，切换即时生效，无需 applyLLM 重建。
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// 自动标题：两个开关都即时生效（各自的写入点每次都读库）。
	if req.TaskAutoTitle != nil {
		if err := s.m.pg.SetBool(db.SettingTaskAutoTitle, *req.TaskAutoTitle); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ChatAutoTitle != nil {
		if err := s.m.pg.SetBool(db.SettingChatAutoTitle, *req.ChatAutoTitle); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	changed := false
	// poolChanged 标记「动态池的形状或判定条件变了」：主开关、自动分配开关、
	// 绑定兜底开关、探测开关、探测周期、质量窗口。这类改动必须走
	// reapplyActiveProfile()（它会在池不再能自动分配时**明确拆掉**全局 provider），
	// 而不是拿旧 cfg 去 applyLLM —— 后者会把刚拆掉的 provider 又建回来，
	// 让「关闭自动分配」在运行时形同虚设。
	poolChanged := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.LLMPoolAutoProbe != nil {
		if err := s.m.pg.SetBool(settingLLMPoolAutoProbe, *req.LLMPoolAutoProbe); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMPoolAutoAssign != nil {
		if err := s.m.pg.SetBool(settingLLMPoolAutoAssign, *req.LLMPoolAutoAssign); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMPoolProbeIntervalSec != nil {
		n := clampInt(*req.LLMPoolProbeIntervalSec, 15, 3600, defaultProbeIntervalSec)
		if err := s.m.pg.SetSetting(settingLLMPoolProbeIntervalSec, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMPoolQualityWindowMin != nil {
		n := clampInt(*req.LLMPoolQualityWindowMin, 5, 1440, defaultQualityWindowMin)
		if err := s.m.pg.SetSetting(settingLLMPoolQualityWindowMin, strconv.Itoa(n)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMPoolAutoProbe != nil || req.LLMPoolAutoAssign != nil || req.LLMPoolProbeIntervalSec != nil || req.LLMPoolQualityWindowMin != nil {
		// 池设置已变更 → 让缓存立即失效（否则 TTL 内还能读到旧值），
		// 重算质量快照，并重建 provider 链（auto_assign 变了链的形状也变）。
		s.invalidateLLMPoolConfig()
		s.refreshLLMQuality()
		poolChanged = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		s.invalidateLLMPoolConfig()
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
		poolChanged = true
	}
	if req.TaskIntelligence != nil || req.CredentialAgent != nil || req.CredentialTraffic != nil {
		if err := s.m.pg.SetIntelligenceSettings(r.Context(), req.TaskIntelligence, req.CredentialAgent, req.CredentialTraffic); err != nil {
			intelligenceError(w, err)
			return
		}
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.GlobalProxy != nil {
		// Validation failure (bad scheme/host) is a client error, not a 500.
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		changed = true // capture-off egress is baked into agents at build time → rebuild
	}
	// P1：操作端代理链 / 会话隔离 / 审计引用。立即生效，无需重建 agent。
	if req.OperationProxyChain != nil {
		if err := s.m.SetOperationProxyChain(*req.OperationProxyChain); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.OperatorSessionIsolation != nil {
		if err := s.m.SetOperatorSessionIsolation(*req.OperatorSessionIsolation); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AuditAuthorizationRef != nil {
		if err := s.m.SetAuditAuthorizationRef(*req.AuditAuthorizationRef); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PassiveLeadsEnabled != nil {
		if err := s.m.SetPassiveLeadsEnabled(*req.PassiveLeadsEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		// The guard's egress fingerprints must track rotated/removed search keys
		// even when no LLM is configured (applyLLM below is skipped then).
		s.refreshGuardSecrets()
		changed = true
	}
	if changed || poolChanged {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if poolChanged {
			// 池的形状/判定条件变了：必须由 reapplyActiveProfile 重新解析「当前该用谁」，
			// 这样当池关闭或自动分配关闭时，全局 provider 会被明确拆除，而不是用旧 cfg
			// 把刚拆掉的链又建回来（那会让开关形同虚设）。
			s.reapplyActiveProfile()
		} else if on {
			if err := s.applyLLM(cfg); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them. Always 200 with {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend   string `json:"web_search_backend"`
		Proxy     string `json:"web_search_proxy"`
		BraveKey  string `json:"brave_search_api_key"`
		TavilyKey string `json:"tavily_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, _ := s.m.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly
	// what's shown — including an intentional "clear proxy to test direct" before saving.
	proxy := strings.TrimSpace(req.Proxy)
	// API keys are secrets the form omits when already saved, so fall back to stored.
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}
	cfg := actool.WebSearchConfig{Backend: backend, BraveAPIKey: braveKey, TavilyAPIKey: tavilyKey, Proxy: proxy}
	// Hard cap so a slow/blocked proxy can't hang the request.
	wall := 30 * time.Second
	// deepseek 的凭据不在表单里，来自当前激活的 LLM 配置；同时它每次搜索都跑一次
	// 模型推理，30s 的通用上限偏紧，单独放宽。这里不预判配置能不能用——测这一下
	// 本来就是给用户自己确认的手段，真跑不通时下面的报错比预判更有信息量。
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel = s.m.deepSeekSearchCreds()
		wall = 120 * time.Second
		// 搜索词由 DeepSeek 端的模型自行决定，"test" 太空泛会让它跳过搜索直接作答。
		probeQuery = "DeepSeek company official website"
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "搜索返回 0 条结果（可能被限流或代理不通）", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under 主 Agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances — the task's exploration graph, assets and goal are untouched, so
// the main agent continues over the same task with a clean transcript/context.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "任务正在删除，无法新建会话")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "任务正在删除，无法发送新消息")
		return
	}
	// 注意:任务暂停(paused)不拦截主 Agent 对话。主 Agent 编排会话独立于 planner/
	// worker 的暂停,暂停中仍可继续对话(暂停只终止其正在进行的那一轮,见 control())。
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // 方式1 上传的文件(路径相对任务工作目录)
		Seg         *int             `json:"seg,omitempty"`         // 目标主会话分段;缺省=最新段
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	// Admission is serialized with deletion's chat cancellation. Mark every chat
	// turn busy before its first activity/file write, including rule-mode turns.
	// If deletion wins the race, the second barrier check rejects this request.
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) {
		s.chatMu.Unlock()
		writeErr(w, 409, "任务正在删除，无法发送新消息")
		return
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		writeErr(w, 409, "主 Agent 正在处理上一条消息，请稍候")
		return
	}
	ctx, cancel := context.WithCancelCause(s.ctx)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: req.Message})
	s.chatBusy[t.ID] = true
	s.chatCancel[t.ID] = cancel
	s.chatMu.Unlock()

	// The turn belongs to whichever main-agent segment the user is chatting in (any
	// segment is interactive, like the top-level chat conversations). Stamp every
	// mainagent row with it so this turn's transcript + activity land in that segment.
	// Missing seg (older clients) falls back to the newest segment.
	mainSeg := 0
	if req.Seg != nil && *req.Seg >= 0 {
		mainSeg = *req.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg

	// Persist + broadcast the human turn so the 主 Agent 编排会话 survives page
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE). With
	// attachments, the activity's Detail carries {text, attachments} so the transcript
	// renders attachment cards.
	humanTurn := userActivityWithAttachments("mainagent", req.Message, req.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if s.taskRuntimeAvailable(t, "mainagent") {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a per-turn cancellable ctx (NOT r.Context()): the turn can
		// take minutes (multi-tool loop), and binding it to the request lifecycle meant
		// a page reload / proxy timeout cancelled it mid-run ("context canceled"). The
		// steps + final answer stream back live via SSE (worker="mainagent"), so the
		// handler returns immediately and the browser never needs to hold the request.
		go func() {
			defer func() {
				s.finishTaskChat(t.ID, cancel)
			}()
			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner. The final answer
			// is the captured "result" step — no separate reply emit (would duplicate).
			emit := func(rec db.Activity) {
				rec.MainSeg = segPtr
				s.engine.emitActivity(t, rec)
			}
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			resume := func() { s.reviveTask(t) } // set_goals 新增目标 → 把任务拉回 running
			// 把上传附件的【绝对路径】清单拼进发给 agent 的消息,它据此用 Read/Bash 打开文件。
			// taskDir = agent 的工作目录(CWD),与 chatUpload 落盘、ensureRunDir 一致。
			taskDir := filepath.Join(s.m.dir, "tasks", t.ID)
			agentMsg := composeAgentMessage(agentMessage, req.Attachments, taskDir)
			s.engine.BeginLLMCall(t.ID)
			_, err := ma.Chat(ctx, maTaskID, mainSeg, s.m.Assets(), t.Store, t.Goal, agentMsg, emit, t.Notify, resume, t.NotifyGoal, t.NotifyHint)
			s.engine.EndLLMCall(t.ID)
			if err != nil && ctx.Err() == nil {
				s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "（主 Agent 出错：" + err.Error() + "）", MainSeg: segPtr})
			}
		}()
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	reply := s.fallbackChat(t, req.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the no-LLM human-steering handler: simple命令 + 态势摘要.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(m, "意图") || strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "意图"), "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human")
		return "已注入一条高优先级意图：" + text
	case strings.HasPrefix(m, "提示") || strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "提示"), "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil)
		return "已记录提示，规划者下次会读到：" + text
	default:
		assetCounts, _ := s.m.Assets().CountsByType()
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		fnd, _ := t.Store.ListByKind(db.KindFinding, 1000)
		fr, _ := t.Store.Frontier(1000)
		return fmt.Sprintf("（规则模式，未配置 LLM）当前态势：资产 %d，待领意图 %d，确认发现 %d。\n可用指令：以\"意图 ...\"注入意图，\"提示 ...\"给规划者提示。", assets, len(fr), len(fnd))
	}
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, _ := t.Store.ListByKind(db.KindFinding, 1000) // 纯漏洞（事实是独立的 KindFact，不进报告）
	counts := map[string]int{}
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		ns, _ := s.m.Assets().QueryByType(ty, 100000, 0)
		if len(ns) > 0 {
			counts[ty] = len(ns)
		}
	}
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings,
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// --- utils ---

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 默认不向任何来源发跨源许可。管理 API 的读接口能拿到漏洞、凭据、内网会话，
		// 一旦对任意站点开口子，同机或同网段上的一个恶意页面就能借用户的会话读数据。
		// 唯一的历史场景是「本机跑 next dev、前端在另一个端口」——那需要显式
		// JINGWEI_DEV_CORS=1 打开，而且只对回环来源回许可。
		origin := r.Header.Get("Origin")
		u, err := url.Parse(origin)
		host, _, hostErr := net.SplitHostPort(r.Host)
		if hostErr != nil {
			host = r.Host
		}
		devCORS := strings.TrimSpace(os.Getenv("JINGWEI_DEV_CORS")) == "1"
		if devCORS && err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() == host &&
			(host == "localhost" || host == "127.0.0.1" || host == "::1") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Expose-Headers", "Content-Disposition, X-Workspace-Path")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	// 所有 API 都是实时数据：禁止浏览器/代理缓存，避免轮询拿到旧响应。
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

// queryInt reads an integer query parameter with a fallback.
func queryInt(r *http.Request, name string, def int) int {
	return atoiDefault(r.URL.Query().Get(name), def)
}

// findingPOCMetas 一次性取出报告涉及的 nuclei 模板编号元数据，供报告「已知漏洞
// 编号核查」表优先采用模板事实（finding → scan_task_results → poc_templates），
// 而不是从证据文本里正则抠编号。查库失败返回 nil，报告自动降级为纯文本提取。
func (s *Server) findingPOCMetas(fs []*db.DBFinding) map[int64][]db.FindingPOCMeta {
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		if f != nil && f.ID > 0 {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	metas, err := s.m.pg.FindingPOCMetas(ids)
	if err != nil {
		return nil
	}
	return metas
}
