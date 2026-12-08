package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/Domren/jingwei/blob"
	"github.com/Domren/jingwei/db"
)

// D3：导出后库里有一行、盘上有文件、sha 对得上；同一份字节重复导出不涨行。
func TestReportArtifactRecordedWithBytes(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.OpenTestSchema(dsn, "jingwei_test_server")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	task, err := pg.CreateTask("report artifact", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(task.ID, 0, "SQLi", "orders?id=1", "high",
		"参数 id 可注入", "proof: SQL syntax error", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	purgeTaskFixture(t, pg, task.ID)

	dir := t.TempDir()
	m := &Manager{pg: pg, dir: dir}
	bs, err := blob.NewStore(filepath.Join(dir, "blobs"), pg.DB)
	if err != nil {
		t.Fatal(err)
	}
	m.blobs = bs
	s := &Server{m: m}

	rep, err := pg.CreateVulnReport("留档验证报告", nil, []int64{fid})
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.renderVulnReportDOCX(context.Background(), rep)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	sum := sha256.Sum256(out)
	wantHash := hex.EncodeToString(sum[:])

	arts, err := pg.ListReportArtifacts(rep.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts) != 1 {
		t.Fatalf("artifacts = %d, want 1", len(arts))
	}
	a := arts[0]
	if a.BlobHash != wantHash {
		t.Fatalf("blob hash %s != sha256(bytes) %s", a.BlobHash, wantHash)
	}
	if a.Size != int64(len(out)) {
		t.Fatalf("recorded size %d != %d", a.Size, len(out))
	}
	path := filepath.Join(dir, "blobs", wantHash[:2], wantHash+".bin")
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("blob file missing: %v", err)
	}
	if len(onDisk) != len(out) {
		t.Fatalf("on-disk size %d != %d", len(onDisk), len(out))
	}
	if got := sha256.Sum256(onDisk); hex.EncodeToString(got[:]) != wantHash {
		t.Fatal("on-disk bytes do not match the recorded hash")
	}

	// 再导一次：字节相同 → 不新增行，引用计数也不该虚高。
	if _, err := s.renderVulnReportDOCX(context.Background(), rep); err != nil {
		t.Fatalf("second render: %v", err)
	}
	arts2, err := pg.ListReportArtifacts(rep.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts2) != 1 {
		t.Fatalf("artifacts after re-export = %d, want 1（同字节不应多行）", len(arts2))
	}
	obj, err := bs.Stat(wantHash)
	if err != nil {
		t.Fatal(err)
	}
	if obj.Refs != 1 {
		t.Fatalf("blob refs = %d, want 1（重复导出必须撤销多余引用）", obj.Refs)
	}
}
