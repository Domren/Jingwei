package db

import (
	"testing"
)

// 三类后台任务（漏扫 / 子域名 / 弱口令）删除的状态口径：
// queued/paused/blocked 及终态可删，running 拒删；批量删除跳过 running。
func TestScanDeleteAdmissionByStatus(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// queued：未开始，可直接删除。
	queued, err := d.CreateScanTask(ScanTaskInput{Name: "del-queued", Targets: []string{"http://10.0.0.1/"}, Mode: "auto", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteScanTask(queued.ID) })

	// paused：可删。
	paused, err := d.CreateScanTask(ScanTaskInput{Name: "del-paused", Targets: []string{"http://10.0.0.2/"}, Mode: "auto", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.PauseScanTask(paused.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteScanTask(paused.ID) })

	// running：拒绝删除。
	running, err := d.CreateScanTask(ScanTaskInput{Name: "del-running", Targets: []string{"http://10.0.0.3/"}, Mode: "auto", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, running.ID)
	})
	if _, err := d.Exec(`UPDATE scan_tasks SET status='running' WHERE id=$1`, running.ID); err != nil {
		t.Fatal(err)
	}

	if ok, err := d.DeleteScanTask(queued.ID); err != nil || !ok {
		t.Fatalf("queued 应可删: ok=%v err=%v", ok, err)
	}
	if ok, err := d.DeleteScanTask(paused.ID); err != nil || !ok {
		t.Fatalf("paused 应可删: ok=%v err=%v", ok, err)
	}
	if ok, err := d.DeleteScanTask(running.ID); err != nil || ok {
		t.Fatalf("running 应拒删: ok=%v err=%v", ok, err)
	}

	// 批量：queued + running 混合，只删 queued。
	queued2, err := d.CreateScanTask(ScanTaskInput{Name: "del-queued2", Targets: []string{"http://10.0.0.4/"}, Mode: "auto", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteScanTask(queued2.ID) })
	running2, err := d.CreateScanTask(ScanTaskInput{Name: "del-running2", Targets: []string{"http://10.0.0.5/"}, Mode: "auto", Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scan_tasks WHERE id=$1`, running2.ID) })
	if _, err := d.Exec(`UPDATE scan_tasks SET status='running' WHERE id=$1`, running2.ID); err != nil {
		t.Fatal(err)
	}
	n, err := d.DeleteScanTasks([]int64{queued2.ID, running2.ID})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("批量删除应只删 queued（跳过 running），实际删了 %d 条", n)
	}
}
