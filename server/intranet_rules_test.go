package server

import (
	"strconv"
	"strings"
	"testing"
)

// TestIntranetRulesDiscoveryFromARP ARP 邻居要产出端口探测决策，且不重复。
func TestIntranetRulesDiscoveryFromARP(t *testing.T) {
	in := IntranetRuleInput{
		Recon: intranetReconInfo{
			IPs: []string{"172.18.0.4"},
			Neighbors: []intranetNeighbor{
				{IP: "172.18.0.2", MAC: "9e:3f:83:1f:3e:0b", Iface: "eth0"},
				// 重复的邻居要去重。
				{IP: "172.18.0.2", MAC: "9e:3f:83:1f:3e:0b", Iface: "eth0"},
				// 本机 IP 要排除。
				{IP: "172.18.0.4", Iface: "eth0"},
				// 回环/未指定要排除。
				{IP: "127.0.0.1", Iface: "lo"},
				// 公网地址不在内网突防范围。
				{IP: "8.8.8.8", Iface: "eth0"},
			},
		},
		OSKind: intranetOSPosix,
	}
	got := EvaluateIntranetRules(in)

	var arp []IntranetDecision
	for _, d := range got {
		if d.Rule == "discovery.arp_neighbor" {
			arp = append(arp, d)
		}
	}
	if len(arp) != 1 {
		t.Fatalf("应只产出 1 条 ARP 决策（去重+排除本机/回环/公网），got %d: %+v", len(arp), arp)
	}
	if arp[0].Target != "172.18.0.2" {
		t.Errorf("target = %q, want 172.18.0.2", arp[0].Target)
	}
	if !strings.Contains(arp[0].Reason, "9e:3f:83:1f:3e:0b") {
		t.Errorf("reason 应带上 MAC 证据，实际: %s", arp[0].Reason)
	}
	if !strings.Contains(arp[0].Command, "172.18.0.2") {
		t.Errorf("command 应针对目标 IP，实际: %s", arp[0].Command)
	}
}

// TestIntranetRulesRouteSubnet 路由表里的内网段要产出存活探测，
// 默认路由和过大的网段要跳过。
func TestIntranetRulesRouteSubnet(t *testing.T) {
	in := IntranetRuleInput{
		Recon: intranetReconInfo{
			Routes: []intranetRoute{
				{Destination: "default", Gateway: "172.18.0.1", Iface: "eth0"},
				{Destination: "172.18.0.0/16", Iface: "eth0"},
				{Destination: "192.168.10.0/24", Iface: "eth1"},
				// /8 太大，一次扫不完，应跳过交给人工。
				{Destination: "10.0.0.0/8", Iface: "eth2"},
				// 公网网段不在范围。
				{Destination: "203.0.113.0/24", Iface: "eth3"},
			},
		},
		OSKind: intranetOSPosix,
	}
	got := EvaluateIntranetRules(in)

	var routes []IntranetDecision
	for _, d := range got {
		if d.Rule == "discovery.route_subnet" {
			routes = append(routes, d)
		}
	}
	// 172.18.0.0/16 的掩码是 /16，bits-ones=16 >= 2 但 ones=16 < 20，应保留。
	// 10.0.0.0/8 的 ones=8 < 20，应跳过。
	targets := map[string]bool{}
	for _, r := range routes {
		targets[r.Target] = true
	}
	if !targets["172.18.0.0/16"] && !targets["192.168.10.0/24"] {
		t.Errorf("应产出内网网段探测，实际 targets=%v", targets)
	}
	if targets["10.0.0.0/8"] {
		t.Error("/8 网段过大，不应自动探测")
	}
	if targets["203.0.113.0/24"] {
		t.Error("公网网段不应在内网突防范围")
	}
	for _, r := range routes {
		if r.Target == "default" {
			t.Error("默认路由不应产出探测")
		}
	}
}

// TestIntranetRulesPrivilegeSkipsWhenRoot 已经是 root 时提权规则不应空转。
func TestIntranetRulesPrivilegeSkipsWhenRoot(t *testing.T) {
	for _, isRoot := range []bool{true, false} {
		in := IntranetRuleInput{OSKind: intranetOSPosix, IsRoot: isRoot}
		got := EvaluateIntranetRules(in)
		var priv []IntranetDecision
		for _, d := range got {
			if d.Phase == PhasePrivilege {
				priv = append(priv, d)
			}
		}
		if isRoot && len(priv) != 0 {
			t.Errorf("root 时不应产出提权动作，got %d", len(priv))
		}
		if !isRoot && len(priv) == 0 {
			t.Error("非 root 时应产出提权检查")
		}
	}
}

// TestIntranetRulesWindowsBranch Windows 要走 Windows 语法，不能漏出 POSIX 命令。
func TestIntranetRulesWindowsBranch(t *testing.T) {
	in := IntranetRuleInput{
		Recon: intranetReconInfo{
			Neighbors: []intranetNeighbor{{IP: "192.168.1.20", Iface: "Ethernet"}},
		},
		OSKind: intranetOSWindows,
	}
	got := EvaluateIntranetRules(in)
	if len(got) == 0 {
		t.Fatal("Windows 应产出决策")
	}
	sawWindows := false
	for _, d := range got {
		if strings.Contains(d.Command, "powershell") || strings.Contains(d.Command, "whoami /priv") ||
			strings.Contains(d.Command, "cmdkey") || strings.Contains(d.Command, "schtasks") {
			sawWindows = true
		}
		// POSIX 专属语法不该出现在 Windows 分支。
		if strings.Contains(d.Command, "sudo -n -l") || strings.Contains(d.Command, "/dev/tcp") {
			t.Errorf("Windows 分支漏出 POSIX 命令: rule=%s cmd=%s", d.Rule, d.Command)
		}
	}
	if !sawWindows {
		t.Error("Windows 分支应产出 Windows 语法命令")
	}
}

// TestIntranetRulesLateralNeedsOptIn 横向动作破坏性更高，必须显式开启。
func TestIntranetRulesLateralNeedsOptIn(t *testing.T) {
	recon := intranetReconInfo{
		IPs:       []string{"172.18.0.4"},
		Neighbors: []intranetNeighbor{{IP: "172.18.0.2", Iface: "eth0"}},
	}

	off := EvaluateIntranetRules(IntranetRuleInput{Recon: recon, OSKind: intranetOSPosix})
	for _, d := range off {
		if d.Phase == PhaseLateral {
			t.Fatalf("AllowLateral=false 时不应产出横向动作，got rule=%s", d.Rule)
		}
	}

	on := EvaluateIntranetRules(IntranetRuleInput{Recon: recon, OSKind: intranetOSPosix, AllowLateral: true})
	var lateral []IntranetDecision
	for _, d := range on {
		if d.Phase == PhaseLateral {
			lateral = append(lateral, d)
		}
	}
	if len(lateral) == 0 {
		t.Fatal("AllowLateral=true 时应产出横向动作")
	}
	for _, d := range lateral {
		if !d.NeedsScope {
			t.Errorf("横向动作必须标记 NeedsScope（要范围审批），rule=%s", d.Rule)
		}
	}
}

// TestIntranetRulesPersistNeedsOptIn 持久化同样要显式开启。
func TestIntranetRulesPersistNeedsOptIn(t *testing.T) {
	off := EvaluateIntranetRules(IntranetRuleInput{OSKind: intranetOSPosix})
	for _, d := range off {
		if d.Phase == PhasePersist {
			t.Fatalf("AllowPersist=false 时不应产出持久化动作，got rule=%s", d.Rule)
		}
	}
	on := EvaluateIntranetRules(IntranetRuleInput{OSKind: intranetOSPosix, AllowPersist: true})
	var persist []IntranetDecision
	for _, d := range on {
		if d.Phase == PhasePersist {
			persist = append(persist, d)
		}
	}
	if len(persist) == 0 {
		t.Fatal("AllowPersist=true 时应产出持久化动作")
	}
}

// TestIntranetRulesMaxTargetsLimit 目标数要有上限，防止一次扫爆内网。
func TestIntranetRulesMaxTargetsLimit(t *testing.T) {
	neighbors := make([]intranetNeighbor, 0, 100)
	for i := 1; i <= 100; i++ {
		neighbors = append(neighbors, intranetNeighbor{
			IP:    "172.18.0." + strconv.Itoa(i),
			Iface: "eth0",
		})
	}
	in := IntranetRuleInput{
		Recon:      intranetReconInfo{IPs: []string{"172.18.0.200"}, Neighbors: neighbors},
		OSKind:     intranetOSPosix,
		MaxTargets: 10,
	}
	got := EvaluateIntranetRules(in)
	n := 0
	for _, d := range got {
		if d.Rule == "discovery.arp_neighbor" {
			n++
		}
	}
	if n > 10 {
		t.Errorf("MaxTargets=10 时 ARP 决策应不超过 10，got %d", n)
	}
	if n == 0 {
		t.Error("应有产出")
	}
}

// TestIntranetRulesDeterministicOrder 相同输入必须得到相同顺序，
// 否则审计日志对不上、也无法复现。
func TestIntranetRulesDeterministicOrder(t *testing.T) {
	in := IntranetRuleInput{
		Recon: intranetReconInfo{
			IPs:       []string{"172.18.0.4"},
			Neighbors: []intranetNeighbor{{IP: "172.18.0.2"}, {IP: "172.18.0.3"}},
			Routes:    []intranetRoute{{Destination: "192.168.5.0/24", Iface: "eth1"}},
		},
		OSKind:       intranetOSPosix,
		AllowLateral: true,
		AllowPersist: true,
	}
	first := EvaluateIntranetRules(in)
	for i := 0; i < 20; i++ {
		got := EvaluateIntranetRules(in)
		if len(got) != len(first) {
			t.Fatalf("第 %d 次产出数量不同: %d vs %d", i, len(got), len(first))
		}
		for j := range got {
			if got[j].Rule != first[j].Rule || got[j].Target != first[j].Target {
				t.Fatalf("第 %d 次顺序/内容漂移: [%d] %s/%s vs %s/%s",
					i, j, got[j].Rule, got[j].Target, first[j].Rule, first[j].Target)
			}
		}
	}
	// 优先级必须单调不减。
	for i := 1; i < len(first); i++ {
		if first[i].Priority < first[i-1].Priority {
			t.Errorf("优先级未排序: [%d]=%d 在 [%d]=%d 之后",
				i-1, first[i-1].Priority, i, first[i].Priority)
		}
	}
}

// TestIntranetRulesEveryDecisionAuditable 每条决策都要有规则 ID、理由、命令，
// 审计要能回答「为什么在目标上跑了这条」。
func TestIntranetRulesEveryDecisionAuditable(t *testing.T) {
	in := IntranetRuleInput{
		Recon: intranetReconInfo{
			IPs:       []string{"172.18.0.4"},
			Neighbors: []intranetNeighbor{{IP: "172.18.0.2", MAC: "aa:bb:cc:dd:ee:ff"}},
			Routes:    []intranetRoute{{Destination: "192.168.5.0/24", Iface: "eth1"}},
			Hosts:     []intranetHostEntry{{IP: "172.18.0.9", Names: []string{"db01"}}},
		},
		OSKind:       intranetOSPosix,
		AllowLateral: true,
		AllowPersist: true,
	}
	for _, d := range EvaluateIntranetRules(in) {
		if strings.TrimSpace(d.Rule) == "" {
			t.Error("决策缺少 Rule")
		}
		if strings.TrimSpace(d.Reason) == "" {
			t.Errorf("规则 %s 缺少 Reason", d.Rule)
		}
		if strings.TrimSpace(d.Command) == "" {
			t.Errorf("规则 %s 缺少 Command", d.Rule)
		}
		if d.Phase == "" {
			t.Errorf("规则 %s 缺少 Phase", d.Rule)
		}
	}
}

// TestIntranetRulesNoCommandInjection 决策里的 IP 来自目标返回的 recon 数据，
// 必须保证不会把 shell 元字符带进命令。
func TestIntranetRulesNoCommandInjection(t *testing.T) {
	in := IntranetRuleInput{
		Recon: intranetReconInfo{
			IPs: []string{"172.18.0.4"},
			Neighbors: []intranetNeighbor{
				{IP: "172.18.0.2; rm -rf /", Iface: "eth0"},
				{IP: "$(id)", Iface: "eth0"},
				{IP: "172.18.0.5|id", Iface: "eth0"},
			},
		},
		OSKind: intranetOSPosix,
	}
	for _, d := range EvaluateIntranetRules(in) {
		if strings.Contains(d.Command, "rm -rf /") ||
			strings.Contains(d.Command, "$(id)") ||
			strings.Contains(d.Command, "0.5|id") {
			t.Errorf("非法 IP 被拼进命令: rule=%s cmd=%s", d.Rule, d.Command)
		}
	}
}
