package tmpstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrepareAndMakeKeepsEverythingUnderDataDir(t *testing.T) {
	dir := t.TempDir()
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	for _, k := range Kinds {
		if st, err := os.Stat(filepath.Join(dir, "tmp", k)); err != nil || !st.IsDir() {
			t.Fatalf("分区 %s 未创建: %v", k, err)
		}
	}
	work, err := Make(dir, KindWork, "jingwei-report-")
	if err != nil {
		t.Fatal(err)
	}
	if parent := filepath.Dir(work); parent != filepath.Join(dir, "tmp", KindWork) {
		t.Fatalf("临时目录落在 %s，期望在 data/tmp/%s 下", parent, KindWork)
	}
}

func TestSweepOnlyRemovesExpired(t *testing.T) {
	dir := t.TempDir()
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	old, err := Make(dir, KindWork, "old-")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := Make(dir, KindWork, "fresh-")
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	n, err := Sweep(dir, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("swept %d, want 1", n)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("过期目录仍存在")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("未过期目录被误删")
	}
}

// ttl<=0 表示不清理：调用方显式关掉兜底时不能顺手清空一切。
func TestSweepDisabledWithZeroTTL(t *testing.T) {
	dir := t.TempDir()
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	old, _ := Make(dir, KindWork, "old-")
	past := time.Now().Add(-72 * time.Hour)
	_ = os.Chtimes(old, past, past)
	if n, err := Sweep(dir, 0); err != nil || n != 0 {
		t.Fatalf("sweep(0) = %d, %v", n, err)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatal("ttl=0 不应删除任何东西")
	}
}
