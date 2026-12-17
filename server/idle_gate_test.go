package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// P0-2 2026-12-17 空跑闸门真实 DB 验证（v2 时序：先低轮数建基准，再推进）。
// idleHit 判据：轮次从基准推进 >= idleRounds(12) 且四类产出计数不变 → 空跑。
//   - 情形A：最近 3 轮 failed → 闸门拦住 idleHit=false
//   - 情形B：失败连断后 → 闸门放行 idleHit=true
func TestIdleHitLLMFailureGateV2(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	pg := m.pg
	e := NewEngine(nil)
	ctx := context.Background()

	task, err := pg.CreateTaskWithOptions("idle gate v2 fixture", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tid := fmt.Sprintf("%d", task.ID)
	t.Cleanup(func() {
		taskProgressMu.Lock()
		delete(taskProgress, tid)
		taskProgressMu.Unlock()
		_, _ = pg.Exec(`DELETE FROM llm_rounds WHERE task_id=$1`, tid)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	if err := pg.EnsureLLMRoundsTable(); err != nil {
		t.Fatal(err)
	}

	insert := func(i int, status, cls string) {
		end := time.Now()
		r := db.LLMRound{RoundID: fmt.Sprintf("ig-%s-%d", tid, i), TaskID: tid, Worker: "planner",
			Status: status, ErrorClass: cls, Attempts: 1, StartedAt: time.Now().Add(-time.Hour), EndedAt: &end}
		if err := pg.InsertLLMRound(&r); err != nil {
			t.Fatal(err)
		}
	}

	// 基准：1 轮 ok
	insert(0, "ok", "")
	tk := &Task{ID: tid, ExpID: task.ExplorationID}
	if e.idleHit(tk, pg) {
		t.Fatal("baseline idleHit should be false")
	}

	// 补 13 轮 → 共 14，推进 13>=12；最近 3 轮 failed
	for i := 1; i <= 13; i++ {
		st, cl := "ok", ""
		if i >= 11 {
			st, cl = "error", "transport_reset"
		}
		insert(i, st, cl)
	}
	if n, _ := pg.ConsecutiveFailedRounds(ctx, tid); n != 3 {
		t.Fatalf("consecutive failed=%d want 3", n)
	}
	if e.idleHit(tk, pg) {
		t.Fatal("GATE BROKEN: idleHit fired despite 3 consecutive LLM failures")
	}
	t.Log("情形A PASS：连续3轮LLM失败，闸门拦住不判空跑")

	// 打断连续失败 + 再推进轮次
	_, err = pg.Exec(`UPDATE llm_rounds SET status='ok',error_class=NULL WHERE round_id IN ($1,$2)`,
		fmt.Sprintf("ig-%s-13", tid), fmt.Sprintf("ig-%s-12", tid))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := pg.ConsecutiveFailedRounds(ctx, tid); n != 0 {
		t.Fatalf("after break consecutive=%d want 0 (latest ok breaks streak)", n)
	}
	insert(14, "ok", "")
	if !e.idleHit(tk, pg) {
		t.Fatal("idleHit should fire after LLM failure streak broken")
	}
	t.Log("情形B PASS：失败连断后 idleHit 正常判空跑")
}
