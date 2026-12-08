package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Domren/jingwei/db"
)

// E2：对账能数出「库里有一行、盘上没文件」，并在整目录为空时拒绝启动。
func TestReconcileBootDetectsMissingBlobs(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.OpenTestSchema(dsn, "jingwei_test_server")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 造两个对象：一个字节在位，一个只有行。
	present := strings.Repeat("a", 64)
	absent := strings.Repeat("b", 64)
	blobDir := filepath.Join(dir, "blobs", present[:2])
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobDir, present+".bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{present, absent} {
		if _, err := pg.Exec(`INSERT INTO blob_objects(hash, size, mime, ref_count) VALUES($1,1,'x',1)
			ON CONFLICT (hash) DO NOTHING`, h); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM blob_objects WHERE hash = ANY($1)`, []string{present, absent})
	})

	rep, err := ReconcileBoot(pg, dir, true)
	if err != nil {
		t.Fatalf("一个文件在位时不该拒绝启动: %v", err)
	}
	if rep.BlobRows < 2 || rep.BlobMissing < 1 {
		t.Fatalf("对账结果 = %+v，期望至少 2 行 1 缺失", rep)
	}

	// 盘上整目录清空 → 必须拒绝启动（数据目录挂错的典型形态）。
	if err := os.RemoveAll(filepath.Join(dir, "blobs")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReconcileBoot(pg, dir, true); err == nil {
		t.Fatal("blobs 目录本来在却被清空、且库内还有对象时，应当拒绝启动")
	}
	// 目录是这次新建的（首次部署/隔离测试）：空目录合法，只报数不拒绝。
	if _, err := ReconcileBoot(pg, dir, false); err != nil {
		t.Fatalf("新建的空 blobs 目录不该拒绝启动: %v", err)
	}

	// 库里有对象也已清空的情况下，空目录是合法状态（全新部署）。
	if _, err := pg.Exec(`DELETE FROM blob_objects`); err != nil {
		t.Fatal(err)
	}
	if _, err := ReconcileBoot(pg, dir, true); err != nil {
		t.Fatalf("空库 + 空 blobs 应可启动: %v", err)
	}
}
