package agent

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/Domren/jingwei/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// stopGateHooks is the main agent's "don't wrap up while there is still ground to
// cover" gate. It wraps the guard hooks (if any) and adds a Stop-time check: when
// the model decides to end the chat with a plain text reply, the gate inspects the
// task's coverage ledger. If untested assets remain, or intents ended exhausted/
// blocked without a follow-up, it returns a blocking message so the harness
// re-prompts the model (norma/harness/query.go Stop hook path) instead of ending
// the conversation early.
//
// Legal stops are deliberately left alone: user/pause/delete/shutdown cancellations
// never reach the Stop hook; settlement turns skip it in the SDK; a terminal task
// status, disabled coverage, an unanchored scope, an exhausted nudge budget and a
// stalled (no-new-output) trend all return "allow".
type stopGateHooks struct {
	inner harness.HookRunner
	as    *db.AssetStore
	ts    *db.ExplorationStore
	task  int64

	// cfg is read per Stop call so settings take effect without a rebuild.
	cfg func() StopGateConfig

	// state is shared by value-copy semantics of HookRunner (harness holds a copy),
	// so all counters must be pointers.
	state *stopGateState
}

// StopGateConfig controls the gate. Enabled=false restores the legacy behaviour
// (no gate at all); MaxNudges<=0 disables after the default cap.
type StopGateConfig struct {
	Enabled   bool
	MaxNudges int
}

// DefaultStopGateConfig is used when no resolver is wired.
var DefaultStopGateConfig = StopGateConfig{Enabled: true, MaxNudges: 8}

type stopGateState struct {
	nudges atomic.Int64
	// lastFingerprint is the态势 fingerprint at the previous nudge. Two identical
	// fingerprints in a row mean a nudge produced no new output → treat as exhausted.
	lastFingerprint atomic.Value // string
	stalled         atomic.Int64
}

// StopGateReport is the code-level verdict of the gate (also handy for tests
// and ops diagnostics).
type StopGateReport struct {
	Allow       bool
	Reason      string
	Untested    int
	Unfinished  int
	Fingerprint string
}

// evaluateStopGate inspects the task ledger without any model judgement.
func evaluateStopGate(as *db.AssetStore, ts *db.ExplorationStore, taskID int64) StopGateReport {
	if taskID <= 0 || (as == nil && ts == nil) {
		return StopGateReport{Allow: true, Reason: "无任务上下文（测试/跨任务调用）"}
	}
	// 覆盖度功能关闭 → 尊重配置，不拦。
	if as != nil && !as.CoverageEnabled(taskID) {
		return StopGateReport{Allow: true, Reason: "任务关闭了覆盖度功能"}
	}
	var untested []db.CoverageAsset
	if as != nil {
		var err error
		untested, _, err = as.ListUntestedAssetsWithSources(taskID, "", 1, 0)
		if err != nil {
			// 读不出来就放行：gate 绝不能因为 DB 抖动把对话卡死。
			return StopGateReport{Allow: true, Reason: "覆盖度查询失败，放行"}
		}
	}
	var unfinished []*db.Node
	if ts != nil {
		unfinished = unfinishedIntents(ts, 200)
	}

	r := StopGateReport{
		Untested:    len(untested),
		Unfinished:  len(unfinished),
		Fingerprint: fmt.Sprintf("u%d-i%d", len(untested), len(unfinished)),
	}
	if len(untested) == 0 && len(unfinished) == 0 {
		r.Allow, r.Reason = true, "未测资产清零且无未穷尽意图"
		return r
	}
	return r
}

// DiagnoseStopGate exposes the gate's verdict for diagnostics/ops (e.g. "why did
// the chat agent keep going?"). It performs the same read-only ledger check the
// Stop hook uses, without mutating any state.
func DiagnoseStopGate(as *db.AssetStore, ts *db.ExplorationStore, taskID int64) StopGateReport {
	return evaluateStopGate(as, ts, taskID)
}

// unfinishedIntents returns terminal intents that ended without a clean finish
// (exhausted = budget cut, blocked = transport/model failure). done/stopped are
// considered settled: done finished its job, stopped was deliberately killed by
// the planner and must not be resurrected by this gate.
func unfinishedIntents(ts *db.ExplorationStore, limit int) []*db.Node {
	recent := recentTerminalIntents(ts, limit)
	out := make([]*db.Node, 0, len(recent))
	for _, n := range recent {
		if n.State == "exhausted" || n.State == "blocked" {
			out = append(out, n)
		}
	}
	return out
}

func (h stopGateHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner == nil {
		return false, "", nil
	}
	return h.inner.PreToolUse(ctx, name, input)
}

func (h stopGateHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// stopGateNudge is injected as a blocking user message by the harness, which then
// re-prompts the model with it. Keep it short and actionable.
func stopGateNudge(r StopGateReport) string {
	bits := make([]string, 0, 2)
	if r.Untested > 0 {
		bits = append(bits, fmt.Sprintf("范围内仍有未测资产（≥%d 项）", r.Untested))
	}
	if r.Unfinished > 0 {
		bits = append(bits, fmt.Sprintf("有 %d 条意图因预算耗尽/外部故障未善终", r.Unfinished))
	}
	return "【继续约束】不要收尾：" + strings.Join(bits, "；") +
		"。现在**必须调用工具**继续推进：先调 graph_overview / list_untested_assets 核对未测面，" +
		"再用 add_intent 派补测意图或让人确认已探尽；只有工具返回的证据显示确实没有可深入的方向时，才给结论文字。"
}

func (h stopGateHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var prevent bool
	var blocking []string
	var msg string
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// 尊重 guard 的硬停/续跑决策，不叠加。
	if prevent || len(blocking) > 0 {
		return prevent, blocking, msg
	}
	cfg := DefaultStopGateConfig
	if h.cfg != nil {
		cfg = h.cfg()
	}
	if !cfg.Enabled || h.state == nil {
		return false, nil, ""
	}
	max := cfg.MaxNudges
	if max <= 0 {
		max = DefaultStopGateConfig.MaxNudges
	}
	r := evaluateStopGate(h.as, h.ts, h.task)
	if r.Allow {
		return false, nil, ""
	}
	// 同一态势连续两次拦下 = 上次 nudge 没带来新产出，视为穷尽，放行收官。
	var last string
	if v := h.state.lastFingerprint.Load(); v != nil {
		last, _ = v.(string)
	}
	if last == r.Fingerprint {
		h.state.stalled.Add(1)
		if h.state.stalled.Load() >= 2 {
			return false, nil, ""
		}
	} else {
		h.state.stalled.Store(0)
		h.state.lastFingerprint.Store(r.Fingerprint)
	}
	n := h.state.nudges.Add(1)
	if n > int64(max) {
		return false, nil, ""
	}
	return false, []string{stopGateNudge(r)}, ""
}
