package scanner

import "testing"

// PoC 指纹关联（2026-12-20）。
//
// poc_catalog.fingerprint 此前写进库却没参与匹配：MatchTemplates 只比 Tags / 模板 ID / Name，
// 自动采集的国产 PoC 即使推导出了「apache log4j2」这类指纹也永远选不上。这里验证
// fingerprint 进入别名匹配，且不会在无资产指纹时造成误命中。

func TestMatchTemplatesUsesCatalogFingerprint(t *testing.T) {
	metas := []TemplateMeta{
		{ID: 1, TemplateID: "cve-2021-44228-x", Name: "generic-name", Tags: []string{"cve"}, Fingerprint: "apache log4j2"},
		{ID: 2, TemplateID: "cve-2024-9999-y", Name: "other", Tags: []string{"cve"}, Fingerprint: "nginx"},
	}
	// 资产指纹只有一个 Log4j2：Tags/ID/Name 都不含它，只有 fingerprint 能命中。
	ids := MatchTemplates([]string{"Log4j2"}, metas)
	if len(ids) != 1 || ids[0] != 1 {
		t.Fatalf("应通过 fingerprint 命中模板 1，得到 %v", ids)
	}
	// 换成 nginx 时应命中模板 2，证明不是碰巧匹配到了通用词。
	ids = MatchTemplates([]string{"nginx"}, metas)
	if len(ids) != 1 || ids[0] != 2 {
		t.Fatalf("应通过 fingerprint 命中模板 2，得到 %v", ids)
	}
}

func TestMatchTemplatesFingerprintDoesNotFalsePositive(t *testing.T) {
	metas := []TemplateMeta{
		{ID: 1, TemplateID: "cve-2021-44228-x", Name: "generic-name", Tags: []string{"cve"}, Fingerprint: "apache log4j2"},
	}
	// 无资产指纹 + 无 dast 标签：不应因为 catalog 有 fingerprint 就命中。
	if ids := MatchTemplates(nil, metas); len(ids) != 0 {
		t.Fatalf("无资产指纹时不应命中，得到 %v", ids)
	}
	// 资产指纹与 fingerprint 无关时也不能命中。
	if ids := MatchTemplates([]string{"wordpress"}, metas); len(ids) != 0 {
		t.Fatalf("无关指纹不应命中，得到 %v", ids)
	}
}
