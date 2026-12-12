package db

import "testing"

// TestResolveScanResultTaskIDPrefersChildTask 深度任务要挂到真正产生结果的
// POC 子任务，而不是只做汇总的父任务。
func TestResolveScanResultTaskIDPrefersChildTask(t *testing.T) {
	d := openC2TestDB(t)

	// 父任务（parent_id IS NULL）
	var parent int64
	if err := d.QueryRow(`INSERT INTO scan_tasks (name, targets, mode, status, phase, parent_id)
		VALUES ('resolve_parent','["http://r.test"]','auto','done','',NULL) RETURNING id`).Scan(&parent); err != nil {
		t.Fatalf("造父任务失败: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, parent) })

	// POC 子任务
	var child int64
	if err := d.QueryRow(`INSERT INTO scan_tasks (name, targets, mode, status, phase, parent_id)
		VALUES ('resolve_child','["http://r.test"]','auto','done','poc',$1) RETURNING id`, parent).Scan(&child); err != nil {
		t.Fatalf("造子任务失败: %v", err)
	}

	// 结果写在子任务名下（两阶段流水线的实际形态）
	if _, err := d.Exec(`INSERT INTO scan_task_results
		(scan_task_id, template_id, name, severity, host, matched_at, type)
		VALUES ($1,'resolve-tpl','Resolve','high','r.test','http://r.test/','http')`, child); err != nil {
		t.Fatalf("造结果失败: %v", err)
	}

	if got := d.ResolveScanResultTaskID(parent); got != child {
		t.Errorf("应解析到 POC 子任务 %d，实际 %d", child, got)
	}

	// 直接对子任务调用也应返回它自己。
	if got := d.ResolveScanResultTaskID(child); got != child {
		t.Errorf("对子任务调用应返回自身 %d，实际 %d", child, got)
	}
}

// TestResolveScanResultTaskIDFallsBackToParent 还没有结果时退回父任务 ID，
// 不能返回 0——编排可能在扫描刚启动时就被调用。
func TestResolveScanResultTaskIDFallsBackToParent(t *testing.T) {
	d := openC2TestDB(t)

	var parent int64
	if err := d.QueryRow(`INSERT INTO scan_tasks (name, targets, mode, status, phase, parent_id)
		VALUES ('resolve_nores','["http://r2.test"]','auto','queued','',NULL) RETURNING id`).Scan(&parent); err != nil {
		t.Fatalf("造父任务失败: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, parent) })

	if got := d.ResolveScanResultTaskID(parent); got != parent {
		t.Errorf("无结果时应退回父任务 %d，实际 %d", parent, got)
	}

	// 不存在的扫描 ID 也不能返回 0（外键会拒绝）。
	if got := d.ResolveScanResultTaskID(999999999); got != 999999999 {
		t.Errorf("不存在的 ID 应原样返回，实际 %d", got)
	}
}
