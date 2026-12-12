package server

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Domren/jingwei/db"
)

// TestIntranetNcBinNamePicksFlavour 锁定 nc 兜底的选型：裸 nc 优先，busybox 兜底。
func TestIntranetNcBinNamePicksFlavour(t *testing.T) {
	cases := []struct {
		name string
		bins []string
		want string
	}{
		{"bare nc", []string{"nc"}, "nc"},
		{"ncat counts as nc", []string{"ncat"}, "nc"},
		{"busybox only", []string{"busybox"}, "busybox nc"},
		{"both prefers nc", []string{"busybox", "nc"}, "nc"},
		{"neither", []string{"python3", "ssh"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := intranetNcBinName(intranetProbeInfo{Bins: tc.bins})
			if got != tc.want {
				t.Fatalf("intranetNcBinName(%v) = %q, want %q", tc.bins, got, tc.want)
			}
		})
	}
}

// TestIntranetFifoForwardWiresBothDirections 确认 FIFO 转发命令确实把两条 nc
// 互接成双向管道，且监听端口与目标端口都出现在命令里。
func TestIntranetFifoForwardWiresBothDirections(t *testing.T) {
	cmd := intranetFifoForward(7, "", 1080, "10.0.0.5", 22, "nc")

	for _, want := range []string{"mkfifo", "nc -l -p 1080", "10.0.0.5", "22", "jw_tunnel_7.fifo"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("命令缺少 %q\n实际: %s", want, cmd)
		}
	}
	// 双向：监听侧读 fifo、拨号侧写 fifo，两半都要在。
	if !strings.Contains(cmd, "<"+"/tmp/jw_tunnel_7.fifo") || !strings.Contains(cmd, ">"+"/tmp/jw_tunnel_7.fifo") {
		t.Errorf("FIFO 未形成双向管道\n实际: %s", cmd)
	}
	// 必须后台托管并留下 PID，否则 teardown 无从下手。
	if !strings.Contains(cmd, "nohup") || !strings.Contains(cmd, "JW_PID") {
		t.Errorf("命令未后台托管或未回显 PID\n实际: %s", cmd)
	}
	// 管道必须包在 sh -c 里：裸管道会让调用方 shell 挂在开着的管道上，
	// deploy 超时但转发其实已经起来了（busybox 实测）。
	if !strings.Contains(cmd, "sh -c ") {
		t.Errorf("管道未包进 sh -c，deploy 会超时\n实际: %s", cmd)
	}
}

// TestIntranetFifoForwardBusyboxDropsBindFlag busybox nc 的 -l 不接受 -s，
// 带绑定地址时不能生成 GNU 专属的 -s 形态，否则目标上直接报错。
func TestIntranetFifoForwardBusyboxDropsBindFlag(t *testing.T) {
	cmd := intranetFifoForward(3, "127.0.0.1", 9000, "10.0.0.9", 80, "busybox nc")
	if strings.Contains(cmd, "-s ") {
		t.Errorf("busybox 变体不应带 -s 绑定参数\n实际: %s", cmd)
	}
	if !strings.Contains(cmd, "busybox nc -l -p 9000") {
		t.Errorf("busybox 监听形态不对\n实际: %s", cmd)
	}

	gnu := intranetFifoForward(3, "127.0.0.1", 9000, "10.0.0.9", 80, "nc")
	// 整条命令被 sh -c 的 shQuote 包住，内层地址再转义一层 → 形如 -s '\''127.0.0.1'\''
	if !strings.Contains(gnu, `-s '\''127.0.0.1'\''`) {
		t.Errorf("GNU nc 应保留 -s 绑定\n实际: %s", gnu)
	}
}

// TestIntranetPythonForwardShape 确认 python 转发命令结构完整。
func TestIntranetPythonForwardShape(t *testing.T) {
	cmd := intranetPythonForward(11, "0.0.0.0", 2080, "10.0.0.2", 3306)
	for _, want := range []string{"python3 -c", "socket", "SO_REUSEADDR", `"0.0.0.0",2080`, `"10.0.0.2",3306`, "threading.Thread", "JW_PID"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("python 转发命令缺少 %q\n实际: %s", want, cmd)
		}
	}
}

// TestAutoSelectTunnelFallsBackToPython 验证兜底链真的接进了自动选择：
// 只有 python3 的目标应拿到 port_forward 部署命令，而不是报错。
func TestAutoSelectTunnelFallsBackToPython(t *testing.T) {
	tr := &db.IntranetTunnel{ID: 5, ListenPort: 1080, RemoteHost: "10.0.0.5", RemotePort: 22}
	deploy, reason, side := autoSelectTunnelCommand(
		db.IntranetTunnelKindPort, intranetProbeInfo{Bins: []string{"python3"}}, tr)
	if deploy == "" {
		t.Fatalf("只有 python3 的目标应能自动生成转发命令，reason=%s", reason)
	}
	if !strings.Contains(deploy, "python3") {
		t.Errorf("应走 python3 兜底\n实际: %s", deploy)
	}
	if side != db.IntranetListenSideTarget {
		t.Errorf("listen_side = %q, want %q（目标侧监听、目标侧拨号）", side, db.IntranetListenSideTarget)
	}
}

// TestAutoSelectTunnelFallsBackToNc 只有 busybox 的目标应拿到 FIFO 转发命令。
func TestAutoSelectTunnelFallsBackToNc(t *testing.T) {
	tr := &db.IntranetTunnel{ID: 6, ListenPort: 2080, RemoteHost: "10.0.0.7", RemotePort: 445}
	deploy, reason, side := autoSelectTunnelCommand(
		db.IntranetTunnelKindPort, intranetProbeInfo{Bins: []string{"busybox"}}, tr)
	if deploy == "" {
		t.Fatalf("只有 busybox 的目标应能自动生成转发命令，reason=%s", reason)
	}
	if !strings.Contains(deploy, "busybox nc") || !strings.Contains(deploy, "mkfifo") {
		t.Errorf("应走 busybox nc + FIFO 兜底\n实际: %s", deploy)
	}
	if side != db.IntranetListenSideTarget {
		t.Errorf("listen_side = %q, want %q", side, db.IntranetListenSideTarget)
	}
}

// TestAutoSelectTunnelSocks5ExplainsFallback SOCKS5 做不了时，错误信息要指出可用的替代方向。
func TestAutoSelectTunnelSocks5ExplainsFallback(t *testing.T) {
	tr := &db.IntranetTunnel{ID: 8, ListenPort: 1080}
	_, reason, _ := autoSelectTunnelCommand(
		db.IntranetTunnelKindSocks5, intranetProbeInfo{Bins: []string{"python3"}}, tr)
	if !strings.Contains(reason, "port_forward") {
		t.Errorf("SOCKS5 不可用时应提示改用 port_forward\n实际: %s", reason)
	}

	// 真正什么都没有时，不应凭空承诺替代方案。
	_, bare, _ := autoSelectTunnelCommand(
		db.IntranetTunnelKindSocks5, intranetProbeInfo{Bins: []string{}}, tr)
	if strings.Contains(bare, "该目标可以用 port_forward") {
		t.Errorf("无任何可用工具时不应提示替代方案\n实际: %s", bare)
	}
}

// TestAutoSelectTunnelPrefersExistingTools 兜底不能抢在原有工具前面：
// 有 socat/ssh/chisel 时行为必须不变。
func TestAutoSelectTunnelPrefersExistingTools(t *testing.T) {
	tr := &db.IntranetTunnel{ID: 9, ListenPort: 1080, RemoteHost: "10.0.0.5", RemotePort: 22}
	deploy, _, _ := autoSelectTunnelCommand(
		db.IntranetTunnelKindPort, intranetProbeInfo{Bins: []string{"socat", "python3", "nc"}}, tr)
	if !strings.Contains(deploy, "socat") {
		t.Errorf("有 socat 时应优先用它\n实际: %s", deploy)
	}

	// nc 兜底排在 python3 之后。
	deploy2, _, _ := autoSelectTunnelCommand(
		db.IntranetTunnelKindPort, intranetProbeInfo{Bins: []string{"nc", "python3"}}, tr)
	if !strings.Contains(deploy2, "python3") {
		t.Errorf("同时有 python3 与 nc 时应优先 python3\n实际: %s", deploy2)
	}
}

// TestIntranetFifoForwardQuotesRemoteHost 目标地址含 shell 元字符时必须被引住，
// 否则拼进命令会变成注入。命令经 sh -c 包装，内层单引号会被外层再转义一层，
// 分号最终落在引号内、不会被 shell 当成命令分隔符执行。
func TestIntranetFifoForwardQuotesRemoteHost(t *testing.T) {
	evil := "10.0.0.5; touch /tmp/pwned"
	cmd := intranetFifoForward(12, "", 1080, evil, 22, "nc")

	// 地址整体必须落在被外层转义过的单引号里：shQuote 把内层单引号写成
	// 撇号+反斜杠+撇号+撇号，所以这里按同样的四字符序列拼出期望值。
	escaped := string(rune(39)) + string(rune(92)) + string(rune(39)) + string(rune(39))
	quoted := escaped + evil + escaped
	if !strings.Contains(cmd, quoted) {
		t.Errorf("目标地址未被引号包裹，存在命令注入\n期望包含: %s\n实际: %s", quoted, cmd)
	}
	// 绝不能出现 nc 后面直接跟裸地址——那意味着分号会被 shell 当成命令分隔符。
	if strings.Contains(cmd, "nc "+evil) {
		t.Errorf("nc 后直接跟裸地址，注入可执行\n实际: %s", cmd)
	}
	// 内层（sh -c 的参数）必须整体被 shQuote 包住：命令以 sh -c 加单引号开头。
	wantPrefix := "sh -c " + string(rune(39)) + "rm -f "
	if !strings.Contains(cmd, wantPrefix) {
		t.Errorf("内层命令未被 shQuote 包裹\n期望包含: %s\n实际: %s", wantPrefix, cmd)
	}
}

// TestIntranetFifoForwardPortsAreIntegers 端口必须以十进制形式出现，不能漏或串位。
func TestIntranetFifoForwardPortsAreIntegers(t *testing.T) {
	cmd := intranetFifoForward(13, "", 12345, "10.0.0.1", 54321, "nc")
	if !strings.Contains(cmd, "-p "+strconv.Itoa(12345)) {
		t.Errorf("监听端口缺失\n实际: %s", cmd)
	}
	if !strings.Contains(cmd, "54321") {
		t.Errorf("目标端口缺失\n实际: %s", cmd)
	}
}
