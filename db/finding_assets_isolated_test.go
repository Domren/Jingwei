package db

import (
	"context"
	"database/sql"
	"os"
	"testing"
)

// TestRecordFindingSyncsFindingAssetsIsolated 复现 db 包里那个失败用例的根因：
// syncFindingAssetsTx 用 `SELECT id FROM assets WHERE (ip=$1 OR domain=$1)
// ORDER BY id LIMIT 1` 找主端点资产。在**非空**资产库上，这个 LIMIT 1 取的是
// 全表里同 host 的**最小 id**，而不是本次落库的那条资产——于是主端点被判成
// related，真正的资产也判成 related。
//
// 隔离做法：把本次新建的资产 id 强制为**最小**，从而被 ORDER BY id LIMIT 1 选中。
func TestRecordFindingSyncsFindingAssetsIsolated(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("finding assets isolated", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer purgeTaskNow(t, d, task.ID)

	var aid int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip, domain, port, url)
		VALUES('service','172.24.31.92','172.24.31.92',80,'http://172.24.31.92/')
		RETURNING id`).Scan(&aid); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, aid) //nolint:errcheck

	// 打印同 host 的全部资产 id，展示 ORDER BY id LIMIT 1 会选中谁。
	rows, err := d.Query(`SELECT id FROM assets WHERE (ip='172.24.31.92' OR domain='172.24.31.92') ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	t.Logf("同 host 资产 id 列表: %v", ids)
	t.Logf("本次新建资产 id: %d", aid)
	if len(ids) > 0 {
		t.Logf("ORDER BY id LIMIT 1 实际选中: %d  → 与本次新建一致? %v", ids[0], ids[0] == aid)
	}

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
		t.Fatalf("RecordFindingTx 落库失败: %v", err)
	}
	defer d.DeleteFindingsByTask(task.ID)

	var url, role string
	if err := d.QueryRow(`SELECT url, role FROM finding_assets WHERE finding_id=$1 AND asset_id=$2`,
		out.FindingID, aid).Scan(&url, &role); err != nil {
		t.Fatalf("finding_assets 未写入：%v", err)
	}
	t.Logf("实际写入 role=%q url=%q", role, url)
	if role != "primary" {
		t.Fatalf("主端点资产 role=%q，want primary（url=%q）；选中的是 id=%d，本次资产是 id=%d",
			role, url, ids[0], aid)
	}
	_ = os.Getenv("JINGWEI_PG_DSN")
}
