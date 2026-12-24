package scanner

import (
	"context"
	"testing"
	"time"
)

// 单个域名解析失败不该让整批目标失败：这曾导致 3 个目标里 1 个域名不存在时，
// 预扫直接 0 服务、0 POC（实测于任务 #2135）。
func TestResolveToleratesPartialDNSFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	targets := []Target{
		{Kind: KindDomain, Host: "example.com", Raw: "example.com"},
		{Kind: KindDomain, Host: "no-such-host-xyz.invalid", Raw: "no-such-host-xyz.invalid"},
	}
	res, err := Resolve(ctx, targets, 64)
	if err != nil {
		t.Fatalf("部分解析失败不应整体报错，实际: %v", err)
	}
	if len(res.IPs) == 0 {
		t.Fatalf("example.com 应解析出 IP，实际为空")
	}
	if _, ok := res.Unresolved["no-such-host-xyz.invalid"]; !ok {
		t.Fatalf("失败域名应记入 Unresolved，实际: %v", res.Unresolved)
	}
}

// 全部域名都失败时才整体报错，且错误里带上域名。
func TestResolveAllDNSFailureStillErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	targets := []Target{
		{Kind: KindDomain, Host: "no-such-host-aaa.invalid", Raw: "no-such-host-aaa.invalid"},
		{Kind: KindDomain, Host: "no-such-host-bbb.invalid", Raw: "no-such-host-bbb.invalid"},
	}
	if _, err := Resolve(ctx, targets, 64); err == nil {
		t.Fatalf("全部解析失败时应报错")
	}
}
