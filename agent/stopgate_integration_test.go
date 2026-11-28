package agent

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
)

// gateProbeProvider ends every turn with plain text and no tool call — the exact
// shape that would normally produce ReasonCompleted. Counts turns so we can tell
// whether the Stop hook forced another round.
type gateProbeProvider struct {
	turns int
}

func (p *gateProbeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.turns++
	return llm.Message{}, "", llm.Usage{}, nil
}

func (p *gateProbeProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.turns++
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "我先收尾了"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

type gateProbeHooks struct {
	blocking []string
	calls    int
}

func (h *gateProbeHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (h *gateProbeHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *gateProbeHooks) Stop(_ context.Context, msgs []llm.Message) (bool, []string, string) {
	h.calls++
	t := len(msgs)
	if len(h.blocking) > 0 {
		b := h.blocking
		h.blocking = nil
		return false, b, ""
	}
	_ = t
	return false, nil, ""
}

// 端到端验证 SDK 的 Stop-hook 通道：hook 返回 blocking 消息时，harness 会把它
// 注入 user 并强制再跑一轮（norma/harness/query.go 的 ContinueStopHookBlocking）。
// 这是"继续约束"能阻止对话提前收尾的底层机制。
func TestStopGateHookForcesAnotherTurn(t *testing.T) {
	p := &gateProbeProvider{}
	h := &gateProbeHooks{blocking: []string{"【继续约束】范围内仍有未测资产，继续推进"}}
	opts := agentcore.Options{
		Provider: p,
		SystemPrompt: []string{"test"},
		Hooks:    h,
		Tools:    nil,
	}
	_, reason, err := captureRun(context.Background(), opts, "总结当前进展", nil)
	if err != nil {
		t.Fatal(err)
	}
	if reason != "completed" {
		t.Fatalf("expected clean completion after nudge, got %q", reason)
	}
	if h.calls < 1 {
		t.Fatalf("Stop hook never fired")
	}
	// harness 的 stopHookActive 让连续空转只推一次（防死循环），所以 hook 只调 1 次；
	// 关键是 provider 从 1 轮变成 2 轮——模型被强制续跑了一轮。
	if p.turns < 2 {
		t.Fatalf("provider ran %d turns; Stop hook did not force a continuation", p.turns)
	}
}

// 对照：hook 不返回 blocking 时，模型自然收尾只跑一轮。
func TestStopGateHookAllowsCleanFinish(t *testing.T) {
	p := &gateProbeProvider{}
	h := &gateProbeHooks{}
	opts := agentcore.Options{Provider: p, SystemPrompt: []string{"test"}, Hooks: h}
	_, _, err := captureRun(context.Background(), opts, "你好", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.turns != 1 {
		t.Fatalf("clean finish should run 1 turn, got %d", p.turns)
	}
}

// 真实 stopGateHooks 的 nudge 文案必须包含"继续"信号——保证注入后模型知道不要收尾。
func TestStopGateNudgeDrivesContinuation(t *testing.T) {
	n := stopGateNudge(StopGateReport{Untested: 1})
	if !strings.Contains(n, "必须调用工具") || !strings.Contains(n, "list_untested_assets") {
		t.Fatalf("nudge must drive a real tool call, not just text: %s", n)
	}
}
