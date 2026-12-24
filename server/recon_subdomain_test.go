package server

import (
	"context"
	"testing"

	"github.com/Domren/jingwei/scanner"
)

// P2 2026-12-17: recon 测绘必须把子域名并入目标，才能被后续端口/HTTP/资产发现覆盖。
func TestReconSubdomainsMergedIntoTasks(t *testing.T) {
	const root = "example-recon.internal"
	// 注入枚举结果：命中 www/api 两个子域。
	stubSubdomainEngine(t, func(ctx context.Context, roots []string, opts scanner.SubdomainOptions) (scanner.SubdomainOutcome, error) {
		return scanner.SubdomainOutcome{
			Roots:           []string{root},
			Queried:         10,
			WildcardRoots:   []string{root},
			WildcardDropped: 3,
			Unresolved:      2,
			PublicOn:        true,
			PublicErrors:    1,
			Found: []scanner.SubdomainFinding{
				{Name: "www." + root, Root: root, Source: scanner.SubdomainSourceDict},
				{Name: "api." + root, Root: root, Source: scanner.SubdomainSourceDict},
			},
		}, nil
	}, nil)

	r := &scanRun{ctx: context.Background()}
	summary := map[string]any{}
	targets := []scanner.Target{{Raw: root, Host: root}}
	extra := r.reconSubdomains(targets, summary, nil)
	if len(extra) != 2 {
		t.Fatalf("want 2 extra subdomain targets, got %d: %+v", len(extra), extra)
	}
	want := map[string]bool{"www." + root: true, "api." + root: true}
	for _, tg := range extra {
		if !want[tg.Host] {
			t.Errorf("unexpected target: %+v", tg)
		}
	}
	if summary["subdomains_found"] != 2 || summary["subdomains_added"] != 2 {
		t.Errorf("summary missing subdomain counts: %+v", summary)
	}
	// 覆盖率缺口字段必须保留在 summary 里，不能只留在引擎结构体里。
	if summary["subdomains_wildcard_dropped"] != 3 || summary["subdomains_unresolved"] != 2 ||
		summary["subdomains_public_errors"] != 1 {
		t.Errorf("summary 丢了覆盖面字段: %+v", summary)
	}
	if txt, _ := summary["subdomains_text"].(string); txt == "" || txt == "本轮枚举完整" {
		t.Errorf("summary 应记录不完整结论，实际 %q", txt)
	}
}

// 纯 IP 目标不该触发子域名枚举（返回 nil，不报错）。
func TestReconSubdomainsSkipsIPOnly(t *testing.T) {
	r := &scanRun{ctx: context.Background()}
	summary := map[string]any{}
	targets := []scanner.Target{{Raw: "1.2.3.4", Host: "1.2.3.4"}}
	if got := r.reconSubdomains(targets, summary, nil); got != nil {
		t.Errorf("IP-only target should yield no subdomains, got %+v", got)
	}
}
