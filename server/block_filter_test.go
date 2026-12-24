package server

import (
	"testing"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/scanner"
)

// 子域名等「发现型」目标并入前必须过 block 规则；命中的只跳过自己，不拖垮整单。
func TestFilterBlockedTargets(t *testing.T) {
	rules := []db.AssetInterceptRule{
		{Kind: "fuzzy_domain", Pattern: ".gov.cn", Enabled: true, Note: "政府站点"},
		{Kind: "cidr", Pattern: "10.0.0.0/8", Enabled: true},
	}
	targets, err := scanner.ParseTargets([]string{
		"api.example.com",       // 保留
		"secret.example.gov.cn", // 命中 fuzzy_domain，跳过
		"10.1.2.3",              // 命中 cidr，跳过
		"www.example.com",       // 保留
	})
	if err != nil {
		t.Fatal(err)
	}
	kept, blocked := filterBlockedTargets(rules, targets)
	if len(kept) != 2 {
		t.Fatalf("kept = %d, want 2: %v", len(kept), kept)
	}
	if len(blocked) != 2 {
		t.Fatalf("blocked = %d, want 2: %v", len(blocked), blocked)
	}
	if kept[0].Host != "api.example.com" || kept[1].Host != "www.example.com" {
		t.Errorf("kept order/content wrong: %+v", kept)
	}
	for _, b := range blocked {
		if b == "" {
			t.Error("empty block reason")
		}
	}
}
