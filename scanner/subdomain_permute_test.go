package scanner

import (
	"reflect"
	"sort"
	"testing"
)

// 排列组合：dnsgen 思想，对已发现子域名派生变体。
func TestPermuteSubdomains(t *testing.T) {
	known := []string{"sso.example.com", "api2.example.com"}
	roots := []string{"example.com"}
	got := PermuteSubdomains(known, roots, 0)

	want := []string{
		"sso.example.com", "api2.example.com", // 原始保留
		"sso-test.example.com", "sso.dev.example.com", // 前后缀
		"api-test.example.com",
		"api1.example.com", "api3.example.com", // 数字变换
	}
	has := map[string]bool{}
	for _, g := range got {
		has[g] = true
	}
	for _, w := range want {
		if !has[w] {
			t.Errorf("missing permutation %q", w)
		}
	}
	// 确定性与去重
	got2 := PermuteSubdomains(known, roots, 0)
	if !reflect.DeepEqual(got, got2) {
		t.Error("permutation not deterministic")
	}
	seen := map[string]bool{}
	for _, g := range got {
		if seen[g] {
			t.Errorf("duplicate permutation %q", g)
		}
		seen[g] = true
	}
	if !sort.StringsAreSorted(got) {
		t.Error("permutations not sorted")
	}
}

// 数字结尾拆分
func TestSplitTrailingNum(t *testing.T) {
	cases := []struct {
		in   string
		stem string
		num  int
	}{
		{"api2", "api", 2},
		{"sso", "sso", -1},
		{"node01", "node", 1},
	}
	for _, c := range cases {
		stem, num := splitTrailingNum(c.in)
		if stem != c.stem || num != c.num {
			t.Errorf("%s -> (%s,%d), want (%s,%d)", c.in, stem, num, c.stem, c.num)
		}
	}
}

// maxOut 上限
func TestPermuteSubdomainsCap(t *testing.T) {
	got := PermuteSubdomains([]string{"sso.example.com"}, []string{"example.com"}, 10)
	if len(got) > 10 {
		t.Errorf("maxOut=10 but got %d", len(got))
	}
}
