package scanner

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// AXFR zone transfer 尝试（2026-12-17）。
//
// 业界做法：对每个权威 NS 请求一次 AXFR，配置失误的服务器会直接吐出整个 zone
// 的全部名字——一次成功顶过几万次字典爆破。现代环境大多拒绝，所以是"可选尝试"，
// 失败静默（不当成错误、不消耗枚举预算），成功则把名字并入候选集。
//
// 关键：DNS 查询一律走系统配置的解析器（读 /etc/resolv.conf），不硬编码公共 DNS——
// 有些网络（如本机 DoH/防火墙环境）对 8.8.8.8 的 UDP/53 不通甚至被拦。
func TryZoneTransfer(ctx context.Context, root string, timeout time.Duration) ([]string, error) {
	root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
	if root == "" {
		return nil, fmt.Errorf("empty root")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	resolver := systemResolverAddr()
	nsNames := queryNS(root, resolver, timeout)
	if len(nsNames) == 0 {
		return nil, nil // 查不到 NS，静默跳过
	}

	seen := map[string]bool{}
	out := make([]string, 0)
	for _, ns := range nsNames {
		if ctx.Err() != nil {
			break
		}
		names, err := axfrFromNS(ctx, root, ns, resolver, timeout)
		if err != nil || len(names) == 0 {
			continue // 大多数 NS 会拒绝 AXFR，属正常
		}
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		if len(out) > 0 {
			break // 一个 NS 成功就够
		}
	}
	sort.Strings(out)
	return out, nil
}

// systemResolverAddr 读 /etc/resolv.conf 的第一个 nameserver；失败回退 127.0.0.53。
func systemResolverAddr() string {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					addr := strings.TrimSpace(parts[1])
					if strings.Count(addr, ":") == 0 && !strings.Contains(addr, ":") {
						addr += ":53"
					} else {
						addr = "[" + addr + "]:53"
					}
					return addr
				}
			}
		}
	}
	return "127.0.0.1:53"
}

func queryNS(root, resolver string, timeout time.Duration) []string {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(root), dns.TypeNS)
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.Exchange(m, resolver)
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range resp.Answer {
		if ns, ok := a.(*dns.NS); ok {
			out = append(out, strings.TrimSuffix(ns.Ns, "."))
		}
	}
	return out
}

func axfrFromNS(ctx context.Context, root, ns, resolver string, timeout time.Duration) ([]string, error) {
	// 解析 NS 的 A 记录（AXFR 走 TCP，需要 IP）
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(ns), dns.TypeA)
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.Exchange(m, resolver)
	if err != nil {
		return nil, err
	}
	var serverIP string
	for _, a := range resp.Answer {
		if ar, ok := a.(*dns.A); ok {
			serverIP = ar.A.String()
			break
		}
	}
	if serverIP == "" {
		if ips, lerr := net.LookupHost(ns); lerr == nil && len(ips) > 0 {
			serverIP = ips[0]
		}
	}
	if serverIP == "" {
		return nil, fmt.Errorf("NS %s 无 A 记录", ns)
	}
	// 抽成独立函数，serverAddr 可注入——生产传 NS:53，测试可传本地 DNS 服务器地址。
	return axfrFromServer(ctx, root, net.JoinHostPort(serverIP, "53"), timeout)
}

// axfrFromServer 对一个明确的 serverAddr(host:port) 发起 AXFR 并汇总名字。
// 独立于 NS 解析，便于用本地自建 DNS 服务器验证成功路径。
func axfrFromServer(ctx context.Context, root, serverAddr string, timeout time.Duration) ([]string, error) {
	t := new(dns.Transfer)
	msg := new(dns.Msg)
	msg.SetAxfr(dns.Fqdn(root))
	ch, err := t.In(msg, serverAddr)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := make([]string, 0)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-timer.C:
			return out, fmt.Errorf("AXFR 超时")
		case env, ok := <-ch:
			if !ok {
				sort.Strings(out)
				return out, nil
			}
			if env.Error != nil {
				return out, env.Error // 通常是 REFUSED，静默处理
			}
			for _, rr := range env.RR {
				switch rr.(type) {
				case *dns.A, *dns.AAAA, *dns.CNAME, *dns.NS, *dns.MX, *dns.SRV:
					name := strings.TrimSuffix(rr.Header().Name, ".")
					if !seen[name] {
						seen[name] = true
						out = append(out, name)
					}
				}
			}
		}
	}
}
