package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// P3 2026-12-17：idleHit 闸门两个边界。
// 边界②：LLM 故障跳过期间刷新观察基准，恢复瞬间（出现 ok 轮、无新流量）不得误判空跑。
// 边界①：跳过超过 idleSkipCeiling 后强制走正常收尾（防 content_policy/400 永久占槽）。
func TestIdleHitGateBoundaries(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	pg := m.pg
	e := NewEngine(nil)
	ctx := context.Background()

	task, err := pg.CreateTaskWithOptions("idle boundary fixture", "goal", db.TaskCreateOptions{})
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
	insert := func(i int, status string) {
		end := time.Now()
		r := db.LLMRound{RoundID: fmt.Sprintf("ib-%s-%d", tid, i), TaskID: tid, Worker: "planner",
			Status: status, Attempts: 1, StartedAt: time.Now().Add(-2 * time.Hour), EndedAt: &end}
		if err := pg.InsertLLMRound(&r); err != nil {
			t.Fatal(err)
		}
	}
	tk := &Task{ID: tid, ExpID: task.ExplorationID}

	// 基准：1 轮 ok
	insert(0, "ok")
	if e.idleHit(tk, pg) {
		t.Fatal("baseline should be false")
	}

	// 补到 14 轮，最近 3 轮 error → consec=3，闸门生效
	for i := 1; i <= 13; i++ {
		st := "ok"
		if i >= 11 {
			st = "error"
		}
		insert(i, st)
	}
	if n, _ := pg.ConsecutiveFailedRounds(ctx, tid); n != 3 {
		t.Fatalf("consec=%d want 3", n)
	}
	// 第一次跳过：应返回 false，且刷新了 st.at / atRound
	beforeAt := taskProgress[tid].at
	beforeRound := taskProgress[tid].atRound
	if e.idleHit(tk, pg) {
		t.Fatal("gate should skip (false)")
	}
	st := taskProgress[tid]
	if !st.at.After(beforeAt) && !st.at.Equal(beforeAt) {
		t.Error("st.at should be refreshed during skip")
	}
	if st.atRound <= beforeRound {
		t.Error("atRound should advance during skip")
	}
	st.llmSkipRounds = 1 // 上面那次跳过计数=1
	t.Log("边界② PASS：跳过期间观察基准被刷新")

	// 边界①：把跳过计数推到上限+1，且墙钟也早已超阈值（模拟 content_policy
	// 长期失败且任务已空转很久）。此时必须不再保护、强制走正常收尾。
	taskProgress[tid].llmSkipRounds = idleSkipCeiling + 1
	taskProgress[tid].at = time.Now().Add(-2 * idleWallClock)
	if !e.idleHit(tk, pg) {
		t.Fatal("after skip ceiling + wallclock exceeded, idleHit must fire")
	}
	t.Log("边界① PASS：跳过超上限后强制走正常收尾（防永久占槽）")
}
