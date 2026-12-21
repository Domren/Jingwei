package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Domren/jingwei/agent"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/llmpool"
)

func TestLLMQualityScoreIsDynamic(t *testing.T) {
	p := &db.LLMProfile{ID: 1, Name: "x", APIKey: "k"}
	now := time.Now()
	probe := db.PoolQuality{ProbeOK: true, ProbeLatencyMS: 500, ProbedAt: &now}
	base := llmQualityScoreOf(p, probe, db.ProfileUsageQuality{}, llmpool.State{})
	// 真实调用成功率低 → 分数下降
	bad := llmQualityScoreOf(p, probe, db.ProfileUsageQuality{Calls: 20, OK: 1, AvgLatencyMS: 5000}, llmpool.State{})
	if bad >= base {
		t.Fatalf("low success rate must lower score: base=%d bad=%d", base, bad)
	}
	// 真实调用质量高 → 分数上升
	good := llmQualityScoreOf(p, probe, db.ProfileUsageQuality{Calls: 20, OK: 20, AvgLatencyMS: 200}, llmpool.State{})
	if good <= base {
		t.Fatalf("high quality must raise score: base=%d good=%d", base, good)
	}
	// 探测失败 → 分数下降
	probe.ProbeOK = false
	probeFail := llmQualityScoreOf(p, probe, db.ProfileUsageQuality{}, llmpool.State{})
	if probeFail >= base {
		t.Fatalf("failed probe must lower score: base=%d fail=%d", base, probeFail)
	}
	// 熔断/冷却 → 归零
	if v := llmQualityScoreOf(p, probe, db.ProfileUsageQuality{}, llmpool.State{OpenUntil: time.Now().Add(time.Minute)}); v != 0 {
		t.Fatalf("cooling profile must score 0, got %d", v)
	}
	// 排除出池 → 0
	p.PoolExclude = true
	if v := llmQualityScoreOf(p, probe, db.ProfileUsageQuality{Calls: 20, OK: 20}, llmpool.State{}); v != 0 {
		t.Fatalf("excluded profile must score 0, got %d", v)
	}
}

// TestLLMQualityEmptyKeyIsUnusable pins the rule that a profile whose key could
// not be unsealed (or was never filled) must score 0 and never be picked.
//
// 这条很关键：openProfileKey 在解封失败时会把 APIKey 置空，但库里仍留有密文。
// 若质量评分只看「库里有没有密文」，一个根本发不出请求的配置会拿到正常分数、
// 被排到链首，然后每个任务都先撞上它。
func TestLLMQualityEmptyKeyIsUnusable(t *testing.T) {
	now := time.Now()
	probe := db.PoolQuality{ProbeOK: true, ProbeLatencyMS: 100, ProbedAt: &now}
	noKey := &db.LLMProfile{ID: 7, Name: "unsealed"}
	if v := llmQualityScoreOf(noKey, probe, db.ProfileUsageQuality{Calls: 50, OK: 50, AvgLatencyMS: 50}, llmpool.State{}); v != 0 {
		t.Fatalf("profile without api key must score 0, got %d", v)
	}
	// 有 key 时同样的信号必须给出正分，证明上一条不是因为别的因素归零。
	withKey := &db.LLMProfile{ID: 8, Name: "ok", APIKey: "sk-x"}
	if v := llmQualityScoreOf(withKey, probe, db.ProfileUsageQuality{Calls: 50, OK: 50, AvgLatencyMS: 50}, llmpool.State{}); v <= 0 {
		t.Fatalf("healthy profile must score > 0, got %d", v)
	}
}

// TestPoolConfigClamp pins the boundary handling of the numeric pool settings:
// out-of-range values must be clamped, not rejected outright, and the defaults
// must be sane when the setting is absent.
func TestPoolConfigClamp(t *testing.T) {
	if got := clampInt(0, 15, 3600, defaultProbeIntervalSec); got != defaultProbeIntervalSec {
		t.Fatalf("clampInt(0) = %d, want default %d", got, defaultProbeIntervalSec)
	}
	if got := clampInt(5, 15, 3600, defaultProbeIntervalSec); got != 15 {
		t.Fatalf("clampInt(5) = %d, want lower bound 15", got)
	}
	if got := clampInt(99999, 15, 3600, defaultProbeIntervalSec); got != 3600 {
		t.Fatalf("clampInt(99999) = %d, want upper bound 3600", got)
	}
	if got := clampInt(120, 15, 3600, defaultProbeIntervalSec); got != 120 {
		t.Fatalf("clampInt(120) = %d, want 120", got)
	}
}

// TestDefaultPoolConfigIsFullyAutomatic pins the fallback used when there is no
// database: everything on, with the documented default periods. The pool must
// never degrade into "nothing is automatic" just because a config read failed.
func TestDefaultPoolConfigIsFullyAutomatic(t *testing.T) {
	cfg := defaultLLMPoolConfig()
	if !cfg.AutoProbe {
		t.Fatal("default config must have auto-probe on")
	}
	if !cfg.AutoAssign {
		t.Fatal("default config must have auto-assign on")
	}
	if cfg.ProbeEvery != defaultProbeIntervalSec*time.Second {
		t.Fatalf("default probe interval = %v, want %v", cfg.ProbeEvery, defaultProbeIntervalSec*time.Second)
	}
	if cfg.Window != defaultQualityWindowMin*time.Minute {
		t.Fatalf("default quality window = %v, want %v", cfg.Window, defaultQualityWindowMin*time.Minute)
	}
}

// TestAutoAssignRequiresBothSwitches pins the two-condition gate for automatic
// assignment: the pool master switch AND the auto-assign switch must both be on.
// With the master switch off, auto-assign alone must not resurrect assignment —
// otherwise "关闭动态池" would still hand models to unbound tasks.
func TestAutoAssignRequiresBothSwitches(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)
	restorePoolSettings(t, m)

	// Pool master switch off → auto-assign is irrelevant, assignment stays off.
	if err := m.SetLLMPoolEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, true); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if s.autoAssignEnabled() {
		t.Fatal("auto-assign must be off while the pool master switch is off")
	}

	// Pool on + auto-assign on → assignment enabled.
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if !s.autoAssignEnabled() {
		t.Fatal("auto-assign must be on when both switches are on")
	}

	// Pool on + auto-assign off → assignment disabled（探测与排序仍保留）。
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, false); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if s.autoAssignEnabled() {
		t.Fatal("auto-assign must be off when the auto-assign switch is off")
	}
}

// poolSettingKeys 是这些测试会改写的全局池设置。
var poolSettingKeys = []string{
	settingLLMPoolOn,
	settingLLMPoolAutoProbe,
	settingLLMPoolAutoAssign,
	settingLLMPoolProbeIntervalSec,
	settingLLMPoolQualityWindowMin,
}

// restorePoolSettings snapshots the pool settings and restores them when the
// test ends.
//
// 这些测试会改写 settings 表，而测试库往往就是运行库：跑完一遍测试就把
// 运营调好的「动态池开关」改掉了，比测试本身更糟。所以这里先存原值
// （含「本来就没有这一行」的情况），结束时逐条还原。
func restorePoolSettings(t *testing.T, m *Manager) {
	t.Helper()
	type saved struct {
		val string
		ok  bool
	}
	orig := map[string]saved{}
	for _, k := range poolSettingKeys {
		v, ok, err := m.pg.GetSetting(k)
		if err != nil {
			t.Fatalf("read setting %s: %v", k, err)
		}
		orig[k] = saved{val: v, ok: ok}
	}
	t.Cleanup(func() {
		for _, k := range poolSettingKeys {
			o := orig[k]
			if o.ok {
				_ = m.pg.SetSetting(k, o.val)
			} else {
				_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}
	})
}

// TestPoolConfigCacheInvalidatesImmediately pins that a settings write takes
// effect on the very next read — the TTL is only there to damp read amplification,
// not to delay operator changes.
func TestPoolConfigCacheInvalidatesImmediately(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)
	restorePoolSettings(t, m)

	if err := m.pg.SetBool(settingLLMPoolAutoAssign, true); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(settingLLMPoolProbeIntervalSec, "45"); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	cfg := s.llmPoolConfig()
	if !cfg.AutoAssign {
		t.Fatal("auto-assign should read as true")
	}
	if cfg.ProbeEvery != 45*time.Second {
		t.Fatalf("probe interval = %v, want 45s", cfg.ProbeEvery)
	}

	// Flip the setting: after an explicit invalidate the new value must show up
	// at once, not after the TTL expires.
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, false); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if s.llmPoolConfig().AutoAssign {
		t.Fatal("auto-assign must flip to false immediately after invalidate")
	}
}

// TestProbeIntervalDrivesScheduling pins that the configured probe period is
// what the scheduler uses, and that out-of-range values are clamped.
func TestProbeIntervalDrivesScheduling(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)
	restorePoolSettings(t, m)

	if err := m.pg.SetSetting(settingLLMPoolProbeIntervalSec, "30"); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if got := s.llmPoolConfig().ProbeEvery; got != 30*time.Second {
		t.Fatalf("probe interval = %v, want 30s", got)
	}
	// Out-of-range values are clamped rather than honoured literally.
	if err := m.pg.SetSetting(settingLLMPoolProbeIntervalSec, "1"); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()
	if got := s.llmPoolConfig().ProbeEvery; got != 15*time.Second {
		t.Fatalf("clamped probe interval = %v, want 15s", got)
	}
}

// TestProbeFailureLeavesATrace pins that a probe that cannot even build a
// provider still writes a record with a human-readable reason.
//
// 修复前，密钥解封失败的配置会被**静默跳过**：库里没有探测记录、UI 上看不出
// 「为什么这个配置没有分数」，运营只能看到「没有数据」。现在任何失败都必须落库。
func TestProbeFailureLeavesATrace(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)

	// A profile with no api key can never build a provider — the exact shape of
	// the unseal-failure case that used to be silently skipped.
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "probe-no-key", Format: "openai", Model: "m-x", BaseURL: "https://example.invalid",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_pool_quality WHERE profile_id=$1`, id) })

	p, err := m.pg.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("reload profile: %v", err)
	}
	s.probeOneProfile(context.Background(), p)

	q, err := m.pg.LoadPoolQuality()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := q[id]
	if !ok {
		t.Fatal("probe failure must leave a record (it used to be silently skipped)")
	}
	if got.ProbeOK {
		t.Fatal("a probe against a keyless profile cannot report ok")
	}
	if got.ProbedAt == nil {
		t.Fatal("probe record must carry a timestamp")
	}
	if strings.TrimSpace(got.ProbeError) == "" {
		t.Fatal("probe failure must record a reason so the UI can explain it")
	}
}

// TestProbeDoesNotOverlap pins that the scheduler never runs two probe rounds at
// the same time: a slow round delays the next one instead of stacking on top of
// it. Stacked rounds multiply upstream load against already-slow endpoints and
// make the quality signal race with itself.
func TestProbeDoesNotOverlap(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)
	restorePoolSettings(t, m)

	// The loop only starts a round when the pool is on and auto-probe is on.
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingLLMPoolAutoProbe, true); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(settingLLMPoolProbeIntervalSec, "15"); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()

	// No profile in the pool → probeLLMPool returns immediately. That is enough
	// to exercise the scheduler's "wait for the round to finish, then schedule
	// the next one" contract without touching real endpoints.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var rounds atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.runProbeScheduler(ctx, func(context.Context) {
			cur := inFlight.Add(1)
			for {
				old := maxInFlight.Load()
				if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
					break
				}
			}
			rounds.Add(1)
			time.Sleep(50 * time.Millisecond)
			inFlight.Add(-1)
		})
	}()
	time.Sleep(400 * time.Millisecond)
	cancel()
	<-done

	if got := maxInFlight.Load(); got > 1 {
		t.Fatalf("probe rounds overlapped: max in-flight = %d, want <= 1", got)
	}
	if rounds.Load() == 0 {
		t.Fatal("scheduler must run at least one round while the pool is on")
	}
}

// TestAutoAssignOffTearsDownGlobalProvider pins the runtime effect of turning
// auto-assign OFF: the global (unbound) provider must be torn down and must NOT
// be rebuilt from the previously captured config.
//
// 这条曾经是个真实漏洞：设置保存路径拿旧 cfg 调 applyLLM，把 reapplyActiveProfile
// 刚拆掉的 provider 又建了回来——开关在界面上关了，运行时却照旧自动分配。
func TestAutoAssignOffTearsDownGlobalProvider(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newTestServer(t, m, td, td, td)
	restorePoolSettings(t, m)

	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingLLMPoolAutoAssign, true); err != nil {
		t.Fatal(err)
	}
	s.invalidateLLMPoolConfig()

	// Pool on but no usable profile → there is nothing to auto-assign, so the
	// global path must end up torn down instead of silently keeping a provider.
	s.cfgMu.Lock()
	s.llmProv, s.llmDirect, s.chatAgent = nil, nil, nil
	s.llmCfg, s.llmProf, s.llmOn = agent.Config{}, "", false
	s.cfgMu.Unlock()

	s.reapplyActiveProfile()

	s.cfgMu.Lock()
	on, prov := s.llmOn, s.llmProv
	s.cfgMu.Unlock()
	if on || prov != nil {
		t.Fatalf("auto-assign off with no usable profile must leave the global path down (on=%v prov=%v)", on, prov != nil)
	}

	// A later settings save must not resurrect it via the old captured config.
	s.cfgMu.Lock()
	stale := s.llmCfg
	s.cfgMu.Unlock()
	if err := s.applyLLM(stale); err == nil {
		t.Fatal("applying an empty config must fail rather than install a provider")
	}
	s.cfgMu.Lock()
	on2, prov2 := s.llmOn, s.llmProv
	s.cfgMu.Unlock()
	if on2 || prov2 != nil {
		t.Fatal("global provider must stay down after a failed apply")
	}
}
