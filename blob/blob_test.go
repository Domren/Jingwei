package blob

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Domren/jingwei/db"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("JINGWEI_PG_DSN")
	if dsn == "" {
		t.Skip("未设置 JINGWEI_PG_DSN，跳过 blob 集成测试")
	}
	d, err := db.OpenTestSchema(dsn, "jingwei_test_blob")
	if err != nil {
		t.Skipf("测试库不可用: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	// 每个用例独立目录，避免互相看到对方残留的 .bin
	s, err := NewStore(t.TempDir(), d.DB)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s
}

func TestPutDedupesAndCounts(t *testing.T) {
	s := testStore(t)
	data := []byte("same-bytes-dedupe-check")

	a, err := s.Put(data, "text/plain")
	if err != nil {
		t.Fatalf("首次 Put: %v", err)
	}
	b, err := s.Put(data, "text/plain")
	if err != nil {
		t.Fatalf("二次 Put: %v", err)
	}
	if a.Hash != b.Hash {
		t.Fatalf("同字节应得到同 hash：%s vs %s", a.Hash, b.Hash)
	}

	// 磁盘上只应有一份
	matches, _ := filepath.Glob(filepath.Join(s.root, "*", "*.bin"))
	if len(matches) != 1 {
		t.Fatalf("同字节应只存 1 份文件，实际 %d: %v", len(matches), matches)
	}

	obj, err := s.Stat(a.Hash)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if obj.Refs != 2 {
		t.Fatalf("两次 Put 后引用数应为 2，实际 %d", obj.Refs)
	}
	// 测试 schema 在同一个测试库上跨轮复用：不清理的话下一轮同字节再 Put 两次
	// 会把计数累到 4，断言在第二轮必挂（go test ./... 连跑两遍就能复现）。
	t.Cleanup(func() {
		_ = s.Release(a.Hash)
		_ = s.Release(a.Hash)
	})
}

func TestReleaseDeletesAtZero(t *testing.T) {
	s := testStore(t)
	data := []byte("release-me")
	obj, err := s.Put(data, "application/octet-stream")
	if err != nil {
		t.Fatal(err)
	}
	path := s.path(obj.Hash)

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("Put 后文件应存在: %v", err)
	}
	if err := s.Release(obj.Hash); err != nil {
		t.Fatalf("首次 Release: %v", err)
	}
	// 计数归零 → 记录与文件都应消失
	if _, err := s.Stat(obj.Hash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("归零后应无记录，得到 %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("归零后应删除文件")
	}
	// 再释放一次 → ErrNotFound（不是静默成功）
	if err := s.Release(obj.Hash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("重复 Release 应报 ErrNotFound，得到 %v", err)
	}
}

func TestOpenReadsBackBytes(t *testing.T) {
	s := testStore(t)
	data := []byte("readback-1234567890")
	obj, err := s.Put(data, "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	rc, meta, err := s.Open(obj.Hash)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("读回字节不一致: %q vs %q", got, data)
	}
	if meta.Size != int64(len(data)) {
		t.Fatalf("size 不一致: %d", meta.Size)
	}
}

func TestOpenMissingFileIsExplicit(t *testing.T) {
	s := testStore(t)
	obj, err := s.Put([]byte("will-lose-file"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	// 模拟"记录在、文件没了"（搬迁/误删/挂载错）
	if err := os.Remove(s.path(obj.Hash)); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Open(obj.Hash)
	if err == nil {
		t.Fatal("文件缺失必须报错，不能假装还在")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("字节缺失")) {
		t.Fatalf("错误信息应点明字节缺失，得到 %v", err)
	}
}

func TestNewStoreRejectsRelativeRoot(t *testing.T) {
	var dbh = testStore(t).db // 复用连接，只测路径校验
	if _, err := NewStore("blobs", dbh); err == nil {
		t.Fatal("相对路径应被拒绝")
	}
}
