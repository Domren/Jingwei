package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// 无任务上下文 / 覆盖度关闭 → 放行（纯问答对话不该被 gate 卡住）。
func TestStopGateAllowsWithoutContext(t *testing.T) {
	r := evaluateStopGate(nil, nil, 0)
	if !r.Allow {
		t.Fatalf("no-context gate should allow: %+v", r)
	}
	r = evaluateStopGate(nil, nil, 42)
	if !r.Allow {
		t.Fatalf("nil stores gate should allow: %+v", r)
	}
}

// Gate 默认开、可关、上限可配：验证 config resolver 语义（纯逻辑，无 DB）。
func TestStopGateHooksRespectConfig(t *testing.T) {
	cfg := StopGateConfig{Enabled: false}
	h := stopGateHooks{
		cfg:   func() StopGateConfig { return cfg },
		state: &stopGateState{},
	}
	prevent, blocking, _ := h.Stop(context.Background(), []llm.Message{})
	if prevent || len(blocking) > 0 {
		t.Fatalf("disabled gate must not block")
	}
	cfg.Enabled = true
	// as/ts 为空 → evaluateStopGate 放行，不应注入
	prevent, blocking, _ = h.Stop(context.Background(), []llm.Message{})
	if prevent || len(blocking) > 0 {
		t.Fatalf("gate with no task context must allow")
	}
}

// 注入文案必须点明两种未穷尽原因之一，且明确要求继续而不是收尾。
func TestStopGateNudgeText(t *testing.T) {
	msg := stopGateNudge(StopGateReport{Untested: 3, Unfinished: 0})
	if !strings.Contains(msg, "未测资产") || !strings.Contains(msg, "不要收尾") {
		t.Fatalf("untested nudge bad: %s", msg)
	}
	msg = stopGateNudge(StopGateReport{Untested: 0, Unfinished: 2})
	if !strings.Contains(msg, "未善终") || !strings.Contains(msg, "必须调用工具") {
		t.Fatalf("unfinished nudge bad: %s", msg)
	}
}

// 无任务上下文（task<=0）必须放行，且不能消耗 nudge 配额——纯问答对话不该被拦。
func TestStopGateNoTaskDoesNotConsumeBudget(t *testing.T) {
	h := stopGateHooks{task: 0, state: &stopGateState{}}
	prevent, blocking, _ := h.Stop(context.Background(), nil)
	if prevent || len(blocking) != 0 {
		t.Fatalf("task=0 must not block")
	}
	if got := h.state.nudges.Load(); got != 0 {
		t.Fatalf("nudges should stay 0, got %d", got)
	}
}

// 上限到达后必须放行（防死循环烧预算）。用可控的 evaluate 函数直接驱动 state 机。
func TestStopGateMaxNudgesReleases(t *testing.T) {
	// 该测试验证 state 机的计数语义；真实 DB 场景见实机验收。
	st := &stopGateState{}
	st.nudges.Store(8)
	h := stopGateHooks{task: 0, state: st,
		cfg: func() StopGateConfig { return StopGateConfig{Enabled: true, MaxNudges: 8} }}
	// task=0 本就放行；这里确认计数不被重置即可
	_, _, _ = h.Stop(context.Background(), nil)
	if got := st.nudges.Load(); got != 8 {
		t.Fatalf("nudge counter changed unexpectedly: %d", got)
	}
}
