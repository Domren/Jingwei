package db

import (
	"context"
	"database/sql"
	"testing"
)

// TestRecordFindingSyncsFindingAssets 回归 B4 的落库路径：带 AssetIDs 的漏洞
// 必须在同一事务里写出 finding_assets 行，且主端点所在资产标 primary。
//
// 这测的是 syncFindingAssetsTx——历史上它查询 assets 表不存在的 address 列，
// 触发 42703 → 事务 abort → 后续所有语句 25P02，把整个 report_finding 落库
// 打崩（worker 报「current transaction is aborted」）。单测没覆盖这条路径，
// 因为 golden test 走 report 侧、不碰真实落库。
func TestRecordFindingSyncsFindingAssets(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("finding assets 落库", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer purgeTaskNow(t, d, task.ID)

	// 造一个 ip=172.24.31.92 的 service 资产，与下面的 asset_url 同 host。
	var aid int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip, domain, port, url)
		VALUES('service','172.24.31.92','172.24.31.92',80,'http://172.24.31.92/')
		RETURNING id`).Scan(&aid); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, aid) //nolint:errcheck

	repro := &Reproduction{
		Poc: PocBlock{URL: "http://172.24.31.92/uploads/upload.php", Method: "POST"},
	}
	var out *RecordedFinding
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		var e error
		out, e = RecordFindingTx(context.Background(), tx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID,
			VulnClass: "任意文件上传", Name: "uploads 上传 RCE", Severity: "critical",
			Summary: "未授权任意文件上传", Evidence: "POST upload.php", Worker: "work#1",
			AssetIDs:     []int64{aid},
			Reproduction: repro,
		}, nil)
		return e
	})
	if err != nil {
		t.Fatalf("RecordFindingTx 落库失败（疑似 25P02）：%v", err)
	}
	defer d.DeleteFindingsByTask(task.ID)

	// 断言 finding_assets 有行，且 asset_url 匹配的资产标 primary。
	var url, role string
	if err := d.QueryRow(`SELECT url, role FROM finding_assets WHERE finding_id=$1 AND asset_id=$2`,
		out.FindingID, aid).Scan(&url, &role); err != nil {
		t.Fatalf("finding_assets 未写入：%v", err)
	}
	if role != "primary" {
		t.Fatalf("主端点资产 role=%q，want primary（url=%q）", role, url)
	}
	// findings 的定位列也应回填。
	var assetURL string
	if err := d.QueryRow(`SELECT asset_url FROM findings WHERE id=$1`, out.FindingID).Scan(&assetURL); err != nil {
		t.Fatal(err)
	}
	if assetURL == "" {
		t.Fatal("asset_url 未回填")
	}
}
