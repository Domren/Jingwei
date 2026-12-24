package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// P0-2 2026-12-17 空跑闸门真实 DB 验证。
//
// 场景：任务连续 12+ 轮无产出（findings/assets/doneIntent/traffic 都不涨），
// 但最近 3 轮都失败在 LLM 上（DSH dial timeout 那种）→ idleHit 必须返回 false，
// 不能把端点故障误判成 done+0 发现。反过来，若最后几轮是 ok，闸门不生效，
// 同样的无产出应当判空跑 true。
func TestIdleHitLLMFailureGate(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	pg := m.pg
	e := NewEngine(nil)
	ctx := context.Background()

	task, err := pg.CreateTaskWithOptions("idle gate fixture", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tid := fmt.Sprintf("%d", task.ID)
	t.Cleanup(func() {
		taskProgressMu.Lock()
		delete(taskProgress, tid)
		taskProgressMu.Unlock()
		_, _ = pg.Exec(`DELETE FROM llm_rounds WHERE task_id=$1`, tid)
		_, _ = pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	if err := pg.EnsureLLMRoundsTable(); err != nil {
		t.Fatal(err)
	}

	// 插 13 轮：前 10 轮 ok，最近 3 轮 failed（error_class=transport）
	for i := 0; i < 13; i++ {
		status, cls := "ok", ""
		if i >= 10 {
			status, cls = "error", "transport_reset"
		}
		r := db.LLMRound{
			RoundID:    fmt.Sprintf("idle-gate-%s-%d", tid, i),
			TaskID:     tid,
			Worker:     "planner",
			Status:     status,
			ErrorClass: cls,
			Attempts:   1,
			StartedAt:  time.Now().Add(-time.Duration(20-i) * time.Minute),
			EndedAt:    func() *time.Time { x := time.Now().Add(-time.Duration(20-i) * time.Minute); return &x }(),
		}
		if err := pg.InsertLLMRound(&r); err != nil {
			t.Fatalf("insert round %d: %v", i, err)
		}
	}
	// 确认 DB 口径：13 轮、连续失败 3
	if n, _ := pg.ConsecutiveFailedRounds(ctx, tid); n != 3 {
		t.Fatalf("consecutive failed = %d, want 3", n)
	}

	tk := &Task{ID: tid, ExpID: task.ExplorationID}
	// 第一次：建立基准（无产出，rounds=13）
	if e.idleHit(tk, pg) {
		t.Fatal("first idleHit should establish baseline (false)")
	}
	// 第二次：计数未变、rounds 已远超 idleRounds，但 LLM 连续失败 3 → 闸门应拦住
	if e.idleHit(tk, pg) {
		t.Fatal("idleHit must NOT fire while 3 consecutive LLM failures (gate broken)")
	}

	// 把最新失败轮改成 ok，打断连续失败（连续数降到 0）
	lastID := fmt.Sprintf("idle-gate-%s-12", tid)
	_, err = pg.Exec(`UPDATE llm_rounds SET status='ok', error_class=NULL WHERE round_id=$1`, lastID)
	if err != nil {
		t.Fatal(err)
	}
	// 但其实 11 号仍是 error，连续数=2（<3）；再改 11 号
	_, err = pg.Exec(`UPDATE llm_rounds SET status='ok', error_class=NULL WHERE round_id=$1`,
		fmt.Sprintf("idle-gate-%s-11", tid))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := pg.ConsecutiveFailedRounds(ctx, tid); n != 0 {
		t.Fatalf("after edits consecutive failed = %d, want 0", n)
	}
	// 修复②：闸门跳过期间刷新了 atRound，恢复后需再推进 >= idleRounds 轮才判空跑。
	for i := 15; i <= 27; i++ {
		r := db.LLMRound{RoundID: fmt.Sprintf("idle-gate-%s-%d", tid, i), TaskID: tid,
			Status: "ok", Attempts: 1, StartedAt: time.Now().Add(-time.Hour)}
		end := time.Now()
		r.EndedAt = &end
		if err := pg.InsertLLMRound(&r); err != nil {
			t.Fatal(err)
		}
	}
	if !e.idleHit(tk, pg) {
		t.Fatal("idleHit should fire after streak broken and rounds advanced")
	}
}
