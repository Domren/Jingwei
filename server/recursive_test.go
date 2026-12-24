package server

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Domren/jingwei/scanner"
)

// 递归阶段：从已发现的一级子域名里挑出可作为新根继续枚举的名字。
// 排除 www/mail 等叶子，最多 limit 个，跳过多级名字（交给更深的递归层）。
func TestPickRecursiveRoots(t *testing.T) {
	roots := []string{"example.com"}
	known := []string{
		"www.example.com",     // 叶子，跳过
		"mail.example.com",    // 叶子，跳过
		"dev.example.com",     // 应作为递归根
		"api.example.com",     // 应作为递归根
		"a.b.example.com",     // 多级，跳过（本层只处理一级）
		"example.com",         // 根本身，跳过
		"other.org",           // 不在授权根下，跳过
		"staging.example.com", // 应作为递归根
	}
	got := pickRecursiveRoots(known, roots, 10)
	want := []string{"dev.example.com", "api.example.com", "staging.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pickRecursiveRoots = %v, want %v", got, want)
	}

	// limit 生效：只取前 1 个
	got2 := pickRecursiveRoots(known, roots, 1)
	if len(got2) != 1 || got2[0] != "dev.example.com" {
		t.Fatalf("limit=1 got %v", got2)
	}
}

// 递归真实产出：验证对二级根 dev.example.com 做枚举能拿到三级名字。
// 复用 scanner 层的可注入枚举（subdomainEnumerate 包变量），验证递归这一环打通。
func TestRecursiveEnumerationYieldsThirdLevel(t *testing.T) {
	oldEnum := subdomainEnumerate
	oldResolve, oldAXFR := reconResolveCandidateNames, reconTryZoneTransfer
	t.Cleanup(func() {
		subdomainEnumerate = oldEnum
		reconResolveCandidateNames = oldResolve
		reconTryZoneTransfer = oldAXFR
	})

	var recursiveCalls []string
	subdomainEnumerate = func(_ context.Context, roots []string, _ scanner.SubdomainOptions) (scanner.SubdomainOutcome, error) {
		out := scanner.SubdomainOutcome{Roots: roots}
		for _, rt := range roots {
			switch rt {
			case "example.com":
				out.Found = append(out.Found, scanner.SubdomainFinding{Name: "dev.example.com", Root: rt, Source: scanner.SubdomainSourceDict})
			case "dev.example.com":
				recursiveCalls = append(recursiveCalls, rt)
				out.Found = append(out.Found, scanner.SubdomainFinding{Name: "api.dev.example.com", Root: rt, Source: scanner.SubdomainSourceDict})
			}
		}
		return out, nil
	}
	reconResolveCandidateNames = func(*scanRun, []string, time.Duration) []string { return nil }
	reconTryZoneTransfer = func(context.Context, string, time.Duration) ([]string, error) { return nil, nil }

	r := &scanRun{ctx: context.Background()}
	summary := map[string]any{}
	extra := r.reconSubdomains([]scanner.Target{{Raw: "example.com", Host: "example.com"}}, summary, nil)

	if len(recursiveCalls) != 1 || recursiveCalls[0] != "dev.example.com" {
		t.Fatalf("应对二级根 dev.example.com 再枚举一次，实际调用：%v", recursiveCalls)
	}
	got := map[string]bool{}
	for _, tg := range extra {
		got[tg.Host] = true
	}
	if !got["api.dev.example.com"] {
		t.Fatalf("递归枚举出的三级子域应并入结果，实际：%v", extra)
	}
	if summary["subdomains_recursive_hits"] != 1 {
		t.Fatalf("递归命中数未记录：%v", summary)
	}
}
