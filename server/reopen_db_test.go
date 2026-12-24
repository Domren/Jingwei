package server

import (
	"strconv"
	"testing"
)

// P2 2026-12-17：终态复活（done/failed）时 DB 的 deadline_at / stop_reason 必须清掉，
// 否则复活后任务带着过去的 deadline 与旧收尾原因，状态机语义错乱。
func TestApplyTaskAdmissionClearsDeadlineAndStopReasonOnTerminalRevival(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()

	for _, terminal := range []string{"done", "failed"} {
		t.Run(terminal, func(t *testing.T) {
			task, err := m.CreateTask("revival-"+terminal, "goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			taskID, _ := strconv.ParseInt(task.ID, 10, 64)
			defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
			// 模拟空跑/超时收尾后的库状态：终态 + 过去的 deadline + 收尾原因
			_, err = m.pg.Exec(`UPDATE tasks SET status=$2,
				completed_at=now(),
				deadline_at=now() - interval '1 hour',
				stop_reason='连续多轮无推进',
				first_run_at=now() - interval '2 hour'
				WHERE id=$1`, taskID, terminal)
			if err != nil {
				t.Fatal(err)
			}
			// 复活：expectedStatus=终态，新状态=running
			if err := m.ApplyTaskAdmission(task.ID, terminal, "running", false, "resume", false); err != nil {
				t.Fatal(err)
			}
			var deadlineSet, stopReason string
			var firstRunSet bool
			err = m.pg.QueryRow(`SELECT
				CASE WHEN deadline_at IS NULL THEN '' ELSE 'set' END,
				COALESCE(stop_reason,'MISSING'),
				first_run_at IS NOT NULL
				FROM tasks WHERE id=$1`, taskID).Scan(&deadlineSet, &stopReason, &firstRunSet)
			if err != nil {
				t.Fatal(err)
			}
			if deadlineSet != "" {
				t.Errorf("%s revival: deadline_at should be NULL, got %q", terminal, deadlineSet)
			}
			if stopReason == "连续多轮无推进" {
				t.Errorf("%s revival: stop_reason should be cleared", terminal)
			}
		})
	}
}
