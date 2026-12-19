package db

import "testing"

// 任务暂停/恢复（2026-12-19）。
//
// 暂停与取消的区别在于「不是终态」：暂停的任务要能原样放回队列，服务重启也不能把它
// 当成中断任务标成失败。所以这里每条不变量都对应一个会让「先暂停、升级、再接着干」
// 悄悄失效的场景。

func pauseTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// 排队 → 暂停 → 恢复，状态来回切换且不影响其他字段。
func TestScanTaskPauseResume(t *testing.T) {
	d := pauseTestDB(t)
	task, err := d.CreateScanTask(ScanTaskInput{
		Name: "pause-resume", Targets: []string{"http://10.0.0.1/"}, Mode: "auto", Ports: "80",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, task.ID) })

	ok, err := d.PauseScanTask(task.ID)
	if err != nil || !ok {
		t.Fatalf("暂停排队中的扫描应成功：ok=%v err=%v", ok, err)
	}
	got, err := d.GetScanTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "paused" || got.Stage != "paused" {
		t.Fatalf("暂停后状态应为 paused/paused，实际 %s/%s", got.Status, got.Stage)
	}

	// 暂停的任务不能被取消（取消只认 queued/running），也不该被重复暂停。
	if ok, _ := d.CancelScanTask(task.ID); ok {
		t.Fatal("已暂停的任务不应被取消")
	}
	if ok, _ := d.PauseScanTask(task.ID); ok {
		t.Fatal("已暂停的任务不应被重复暂停")
	}

	ok, err = d.ResumeScanTask(task.ID)
	if err != nil || !ok {
		t.Fatalf("恢复暂停的扫描应成功：ok=%v err=%v", ok, err)
	}
	got, err = d.GetScanTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "queued" || got.Stage != "queued" {
		t.Fatalf("恢复后状态应为 queued/queued，实际 %s/%s", got.Status, got.Stage)
	}
	// 恢复后不能还留着「续扫」标记，否则执行器会跳过本该跑的阶段。
	if got.ResumeRequested {
		t.Fatal("没有检查点的任务恢复时不应带 resume_requested")
	}
}

// 关键保证：运行中的任务被暂停后，执行器收尾写终态不能把暂停覆盖掉。
// 否则「暂停」在界面上显示成功、几秒后任务自己变成 failed。
func TestScanPauseSurvivesExecutorFinish(t *testing.T) {
	d := pauseTestDB(t)
	task, err := d.CreateScanTask(ScanTaskInput{
		Name: "pause-running", Targets: []string{"http://10.0.0.1/"}, Mode: "auto", Ports: "80",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, task.ID) })

	if ok, err := d.ClaimScanTask(task.ID); err != nil || !ok {
		t.Fatalf("认领应成功：ok=%v err=%v", ok, err)
	}
	if ok, err := d.PauseScanTask(task.ID); err != nil || !ok {
		t.Fatalf("暂停运行中的扫描应成功：ok=%v err=%v", ok, err)
	}

	// 执行器被取消 context 后仍会走 FinishScanTask 收尾。
	if err := d.FinishScanTask(task.ID, "failed", "failed", "扫描已中断", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetScanTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "paused" {
		t.Fatalf("执行器收尾覆盖了暂停状态：%s", got.Status)
	}
}

// 暂停时已建立 POC 分片检查点的，恢复后要能续跑而不是从头重跑。
func TestScanResumeKeepsCheckpoint(t *testing.T) {
	d := pauseTestDB(t)
	task, err := d.CreateScanTask(ScanTaskInput{
		Name: "pause-checkpoint", Targets: []string{"http://10.0.0.1/"}, Mode: "auto", Ports: "80",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, task.ID) })

	plan := `{"phase":"poc","targets":["http://10.0.0.1/"],"template_ids":[1],"template_keys":["a"],"digests":["1"]}`
	layout := []ScanShardSpec{{Ordinal: 0, Chunk: 0, Target: "http://10.0.0.1/", Templates: 10}}
	if _, err := d.SaveScanPlan(task.ID, plan, layout); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimScanTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.PauseScanTask(task.ID); err != nil || !ok {
		t.Fatalf("暂停应成功：ok=%v err=%v", ok, err)
	}
	if ok, err := d.ResumeScanTask(task.ID); err != nil || !ok {
		t.Fatalf("恢复应成功：ok=%v err=%v", ok, err)
	}
	got, err := d.GetScanTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "queued" {
		t.Fatalf("恢复后应为 queued，实际 %s", got.Status)
	}
	if !got.ResumeRequested {
		t.Fatal("有 POC 分片检查点的任务恢复时应置 resume_requested，否则已完成的分片要白跑一遍")
	}
}

// 终态任务不能暂停，恢复也只认 paused。
func TestScanPauseEndedTaskNoop(t *testing.T) {
	d := pauseTestDB(t)
	task, err := d.CreateScanTask(ScanTaskInput{
		Name: "pause-ended", Targets: []string{"http://10.0.0.1/"}, Mode: "auto", Ports: "80",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, task.ID) })

	if _, err := d.ClaimScanTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishScanTask(task.ID, "done", "done", "", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.PauseScanTask(task.ID); ok {
		t.Fatal("已完成的任务不应被暂停")
	}
	if ok, _ := d.ResumeScanTask(task.ID); ok {
		t.Fatal("非暂停状态的任务不应被恢复")
	}
}

// 服务重启只把 running 标成失败；暂停的任务必须原样保留，
// 否则「先暂停、升级、再接着干」会变成「升级后任务全没了」。
func TestPausedTaskSurvivesRestartRecovery(t *testing.T) {
	d := pauseTestDB(t)
	paused, err := d.CreateScanTask(ScanTaskInput{
		Name: "pause-restart", Targets: []string{"http://10.0.0.1/"}, Mode: "auto", Ports: "80",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, paused.ID) })
	if ok, err := d.PauseScanTask(paused.ID); err != nil || !ok {
		t.Fatalf("暂停应成功：ok=%v err=%v", ok, err)
	}

	if _, err := d.RecoverInterruptedScanTasks(); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetScanTask(paused.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "paused" {
		t.Fatalf("重启恢复把暂停的任务改成了 %s", got.Status)
	}
}

// 深度利用任务：暂停/恢复 + 收尾不覆盖。
func TestDeepTaskPauseResume(t *testing.T) {
	d := pauseTestDB(t)
	task, err := d.CreateDeepTask(DeepTaskInput{
		Name: "pause-deep", Kind: DeepTaskVerify, Target: "http://127.0.0.1:1/",
		Params: map[string]any{"template_ids": []any{int64(1)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM deep_tasks WHERE id=$1`, task.ID) })

	if ok, err := d.PauseDeepTask(task.ID); err != nil || !ok {
		t.Fatalf("暂停应成功：ok=%v err=%v", ok, err)
	}
	// 执行器收尾不得覆盖暂停。
	if err := d.FinishDeepTask(task.ID, "failed", "failed", "已中断", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM deep_tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "paused" {
		t.Fatalf("执行器收尾覆盖了暂停状态：%s", status)
	}
	if ok, err := d.ResumeDeepTask(task.ID); err != nil || !ok {
		t.Fatalf("恢复应成功：ok=%v err=%v", ok, err)
	}
	if err := d.QueryRow(`SELECT status FROM deep_tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "queued" {
		t.Fatalf("恢复后应为 queued，实际 %s", status)
	}
}

// 子域名任务：这里的收尾写入原先没有 status='running' 守卫，
// 暂停会被执行器覆盖成 failed——回归测试锁住这个修复。
func TestSubdomainTaskPauseResume(t *testing.T) {
	d := pauseTestDB(t)
	task, err := d.CreateSubdomainTask(SubdomainTaskInput{
		Name: "pause-subdomain", Targets: []string{"example.com"}, Options: map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM subdomain_tasks WHERE id=$1`, task.ID) })

	if ok, err := d.PauseSubdomainTask(task.ID); err != nil || !ok {
		t.Fatalf("暂停应成功：ok=%v err=%v", ok, err)
	}
	if err := d.FinishSubdomainTask(task.ID, SubdomainTaskFailed, map[string]any{}, "已中断"); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM subdomain_tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "paused" {
		t.Fatalf("执行器收尾覆盖了暂停状态：%s", status)
	}
	if ok, err := d.ResumeSubdomainTask(task.ID); err != nil || !ok {
		t.Fatalf("恢复应成功：ok=%v err=%v", ok, err)
	}
	if err := d.QueryRow(`SELECT status FROM subdomain_tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "queued" {
		t.Fatalf("恢复后应为 queued，实际 %s", status)
	}
}

// 凭据扫描任务：同样原先没有收尾守卫。
func TestCredTaskPauseResume(t *testing.T) {
	d := pauseTestDB(t)
	task, err := d.CreateCredTask(CredTaskInput{
		Name: "pause-cred", Targets: []string{"127.0.0.1:1"}, Protocols: []string{"ssh"},
		Options: map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM cred_tasks WHERE id=$1`, task.ID) })

	if ok, err := d.PauseCredTask(task.ID); err != nil || !ok {
		t.Fatalf("暂停应成功：ok=%v err=%v", ok, err)
	}
	if err := d.FinishCredTask(task.ID, CredTaskFailed, map[string]any{}, "已中断"); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM cred_tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "paused" {
		t.Fatalf("执行器收尾覆盖了暂停状态：%s", status)
	}
	if ok, err := d.ResumeCredTask(task.ID); err != nil || !ok {
		t.Fatalf("恢复应成功：ok=%v err=%v", ok, err)
	}
	if err := d.QueryRow(`SELECT status FROM cred_tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "queued" {
		t.Fatalf("恢复后应为 queued，实际 %s", status)
	}
}

// 收尾守卫不能误伤正常流程：运行中的任务仍要能正常写成 done。
func TestFinishGuardsDoNotBreakNormalFlow(t *testing.T) {
	d := pauseTestDB(t)

	sub, err := d.CreateSubdomainTask(SubdomainTaskInput{
		Name: "guard-subdomain", Targets: []string{"example.com"}, Options: map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM subdomain_tasks WHERE id=$1`, sub.ID) })
	if _, err := d.Exec(`UPDATE subdomain_tasks SET status='running' WHERE id=$1`, sub.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishSubdomainTask(sub.ID, SubdomainTaskDone, map[string]any{}, ""); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM subdomain_tasks WHERE id=$1`, sub.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "done" {
		t.Fatalf("运行中任务的正常收尾被守卫挡住了：%s", status)
	}

	cred, err := d.CreateCredTask(CredTaskInput{
		Name: "guard-cred", Targets: []string{"127.0.0.1:1"}, Protocols: []string{"ssh"},
		Options: map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM cred_tasks WHERE id=$1`, cred.ID) })
	if _, err := d.Exec(`UPDATE cred_tasks SET status='running' WHERE id=$1`, cred.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishCredTask(cred.ID, CredTaskDone, map[string]any{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT status FROM cred_tasks WHERE id=$1`, cred.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "done" {
		t.Fatalf("运行中任务的正常收尾被守卫挡住了：%s", status)
	}
}
