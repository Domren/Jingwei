package server

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Domren/jingwei/report"
)

// D6：空库启动时内置模板自动进入 blob，且库里只有一份；重复调用不再写字节。
func TestBuiltinTemplateSeedsFromEmbedded(t *testing.T) {
	s, pg, dir := d4Server(t)
	if _, err := pg.Exec(`DELETE FROM report_templates WHERE builtin=true`); err != nil {
		t.Fatal(err)
	}
	s.ensureBuiltinTemplate()

	_, hash, legacy, err := pg.BuiltinReportTemplateRef()
	if err != nil {
		t.Fatalf("内置模板没有写入: %v", err)
	}
	if hash == "" {
		t.Fatal("内置模板没有 blob hash")
	}
	if len(legacy) != 0 {
		t.Fatalf("内置模板仍带 bytea（%d 字节）", len(legacy))
	}
	items, err := pg.ListReportTemplates()
	if err != nil {
		t.Fatal(err)
	}
	var builtin *int
	for i, it := range items {
		if it.Builtin {
			builtin = &i
		}
	}
	if builtin == nil {
		t.Fatal("模板列表里看不到内置模板")
	}
	if got := items[*builtin].Size; got != len(report.DefaultTemplateDOCX) {
		t.Fatalf("内置模板 size = %d, want %d", got, len(report.DefaultTemplateDOCX))
	}
	path := filepath.Join(dir, "blobs", hash[:2], hash+".bin")
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("模板字节缺失: %v", err)
	}
	if !bytes.Equal(onDisk, report.DefaultTemplateDOCX) {
		t.Fatal("blob 里的模板与内置资源不一致")
	}

	// 再调一次：hash 已对齐，不该重新写字节，也不该新增行。
	var before int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM report_templates WHERE builtin=true`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	obj, err := s.m.blobs.Stat(hash)
	if err != nil {
		t.Fatal(err)
	}
	refs := obj.Refs
	s.ensureBuiltinTemplate()
	var after int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM report_templates WHERE builtin=true`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("builtin rows %d → %d，重复调用不应新增", before, after)
	}
	if obj2, err := s.m.blobs.Stat(hash); err != nil || obj2.Refs != refs {
		t.Fatalf("blob refs %d → %d，重复调用不应重写字节", refs, obj2.Refs)
	}
	if id2, hash2, _, _ := pg.BuiltinReportTemplateRef(); hash2 != hash || id2 == 0 {
		t.Fatal("重复调用把内置模板换成了别的对象")
	}
}
