package server

import (
	"context"
	"testing"
)

// R19 序 4 预算闸门在 server 层的纯函数夹具（不连库）。用量查询与轮次计数已在
// db 层夹具覆盖（TaskBudgetUsage / TokenByModel）；这里钉因果映射与协调器守卫。

// settleCause → 终态/台账文案。2026-12-09 起落库终态只有 done/failed：
// 超时 → failed，空跑/预算 → done（状态词表收敛为六种，不再有 budget）。
func TestSettleCauseMapping(t *testing.T) {
	if got := settleTimeout.status(); got != "failed" {
		t.Fatalf("timeout cause must settle to failed, got %q", got)
	}
	if got := settleBudgetRounds.status(); got != "done" {
		t.Fatalf("rounds cause must settle to done, got %q", got)
	}
	if got := settleIdle.status(); got != "done" {
		t.Fatalf("idle cause must settle to done, got %q", got)
	}
	if got := settleBudgetTokens.settleKey(); got != "budget" {
		t.Fatalf("tokens cause must feed TaskClock.Settle=budget, got %q", got)
	}
	if got := settleBudgetRounds.stopReasonText(&Task{MaxRounds: 40}); got != "达到规划轮数上限（max_rounds=40）" {
		t.Fatalf("rounds stop reason mismatch, got %q", got)
	}
	if got := settleBudgetTokens.stopReasonText(&Task{MaxInputTokens: 1500000}); got != "达到输入 token 上限（max_input_tokens=1500000）" {
		t.Fatalf("tokens stop reason mismatch, got %q", got)
	}
	if got := settleTimeout.stopReasonText(&Task{}); got != "到达超时上限" {
		t.Fatalf("timeout stop reason mismatch, got %q", got)
	}
}

// TaskClock.Settle 的取值口径：agent 侧按它挑任务收尾词。反向验证点——若这里把
// budget 误回 "timeout"，预算任务会拿到超时词（「钱烧完」被说成「时间到」）。
func TestSettleKeyFeedsAgentTaskClock(t *testing.T) {
	if got := settleBudgetTokens.settleKey(); got != "budget" {
		t.Fatalf("budget key mismatch, got %q", got)
	}
	if got := settleTimeout.settleKey(); got != "timeout" {
		t.Fatalf("timeout key mismatch, got %q", got)
	}
}

// R23 口径（2026-12-07 起）：即使建任务时没设预算也要起协调器——预算可以事后经
// PATCH /budget 补上，协调器每轮从库里读当前上限。这里钉住「起 + 去重」，
// 顺带覆盖零值 Engine 不 panic（runtimes 表惰性初始化）。
func TestStartBudgetCoordinatorStartsForUnlimitedTask(t *testing.T) {
	e := &Engine{m: &Manager{}} // PG() 为 nil：协调器只做空转，取消 ctx 即退出
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	plain := &Task{}
	plain.ID = "51"
	e.startBudgetCoordinator(ctx, plain)
	if _, ok := e.budgetCoordStarted.Load("51"); !ok {
		t.Fatal("R23：无上限任务也要起预算协调器（预算可事后补上）")
	}
	e.startBudgetCoordinator(ctx, plain) // 第二次只命中去重标记，不得重复注册
	e.runtimeMu.Lock()
	_, hasRuntime := e.runtimes["51"]
	e.runtimeMu.Unlock()
	if !hasRuntime {
		t.Fatal("协调器例程未登记到 runtimes")
	}
}
