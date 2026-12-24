package server

import (
	"sync"
	"testing"
)

// P2 2026-12-17：终态复活必须清掉所有 Engine 门禁，
// 否则 reopen 一个被空跑/超时收尾的任务后 planner/worker 永久跳过。
func TestResetRevivalGatesClearsAllGates(t *testing.T) {
	e := NewEngine(nil)
	const id = "777"
	// 模拟收尾后残留的所有门禁
	e.markSettling(id)
	e.deadline.Store(id, int64(1))
	e.stamped.Store(id, true)
	e.coordStarted.Store(id, true)
	e.budgetCoordStarted.Store(id, true)
	taskProgressMu.Lock()
	taskProgress[id] = &taskProgressState{findings: 1, atRound: 50}
	taskProgressMu.Unlock()

	e.resetRevivalGates(id)

	if e.isSettling(id) {
		t.Error("settling should be cleared")
	}
	maps := map[string]*sync.Map{
		"deadline":           &e.deadline,
		"stamped":            &e.stamped,
		"coordStarted":       &e.coordStarted,
		"budgetCoordStarted": &e.budgetCoordStarted,
	}
	for name, m := range maps {
		if _, ok := m.Load(id); ok {
			t.Errorf("%s gate should be cleared", name)
		}
	}
	taskProgressMu.Lock()
	_, hasProgress := taskProgress[id]
	taskProgressMu.Unlock()
	if hasProgress {
		t.Error("taskProgress should be cleared")
	}
	// 别名行为一致
	e.markSettling("888")
	e.resetTimeoutRevival("888")
	if e.isSettling("888") {
		t.Error("resetTimeoutRevival alias should also clear settling")
	}
}
