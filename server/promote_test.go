package server

import (
	"strconv"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// P4 2026-12-17：promote 精度（1ms 不被 PG 微秒吞）+ 状态边界（只接受 queued）。
func TestPromoteTaskPrecisionAndState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()

	mk := func(name, status string, queued bool, qa time.Time) (*Task, int64) {
		task, err := m.CreateTaskWithOptions(name, "goal", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		_, err = m.pg.Exec(`UPDATE tasks SET status=$2, queued=$3, queued_at=$4 WHERE id=$1`,
			id, status, queued, qa)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		return task, id
	}

	// 队首任务：queued，队首时间
	now := time.Now().Add(-time.Hour)
	_, headID := mk("head", "queued", true, now)
	// 插队任务：queued，更晚的时间
	_, promID := mk("promote-me", "queued", true, now.Add(time.Minute))

	ok, err := m.PromoteTask(strconv.FormatInt(promID, 10))
	if err != nil || !ok {
		t.Fatalf("promote queued task failed: ok=%v err=%v", ok, err)
	}
	var headQA, promQA time.Time
	_ = m.pg.QueryRow(`SELECT queued_at FROM tasks WHERE id=$1`, headID).Scan(&headQA)
	_ = m.pg.QueryRow(`SELECT queued_at FROM tasks WHERE id=$1`, promID).Scan(&promQA)
	delta := headQA.Sub(promQA)
	if delta < time.Millisecond {
		t.Fatalf("precision lost: head-prom delta = %v, want >= 1ms", delta)
	}
	if delta > 2*time.Millisecond {
		t.Fatalf("delta too large: %v", delta)
	}
	t.Logf("精度 PASS：插队后领先队首 %v（>=1ms，未被微秒精度吞掉）", delta)

	// paused 与 created 不可插队
	for _, tc := range []struct {
		status string
		queued bool
	}{
		{"paused", false},
		{"created", false},
	} {
		_, id := mk("bad-"+tc.status, tc.status, tc.queued, now.Add(2*time.Minute))
		ok, err := m.PromoteTask(strconv.FormatInt(id, 10))
		if ok || err == nil {
			t.Errorf("%s task should be rejected (ok=%v err=%v)", tc.status, ok, err)
		}
	}
	t.Log("状态边界 PASS：paused/created 被拒绝")

	// 不存在任务返回 sql.ErrNoRows（HTTP 层映射 404）
	_, err = m.PromoteTask("999999999")
	if err == nil {
		t.Error("nonexistent task should error")
	}
}
