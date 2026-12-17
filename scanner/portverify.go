package scanner

// 端口暴露核验：TCP 连上不等于服务存在。
//
// 背景：scanPortsWithDial 只要 TCP 握手成功就把端口记为开放，服务名按端口号
// 猜（PortLabel）。中间设备（CDN/WAF/透明代理/蜜罐）会对任意端口直接 accept，
// 于是扫出一堆「MySQL/RDP 对外暴露」的假发现，核验成本全压在后面。
//
// 这里对「没有被动 banner、也没有 TLS」的端口补一次协议级主动探测：
// 按服务类型发最小探测包，只有拿到该协议应有的应答字节才算确认（Verified）。
// 拿不到证据的端口仍然保留在资产里，但不会据此生成「服务对外暴露」发现。

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// portProbe 描述一种服务的最小主动探测。
type portProbe struct {
	// send 是要写出的字节；为空表示只做被动读取（服务端先说话的协议）。
	send []byte
	// expect 是判定应答的子串集合，命中任一即视为协议确认。
	expect []string
	// hex 为 true 时按十六进制比对（用于二进制协议）。
	hex bool
	// hexOffset 指定从应答的第几个字节开始比对（0=从开头）。
	// 例如 MongoDB 的 OP_REPLY opcode 在固定偏移处，不能用前缀匹配。
	hexOffset int
}

func probeFor(service string) (portProbe, bool) {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "redis":
		return portProbe{send: []byte("PING\r\n"), expect: []string{"+PONG", "-NOAUTH", "-ERR", "-DENIED"}}, true
	case "memcached":
		return portProbe{send: []byte("version\r\n"), expect: []string{"VERSION"}}, true
	case "zookeeper":
		return portProbe{send: []byte("ruok"), expect: []string{"imok"}}, true
	case "postgresql":
		// SSLRequest：服务端回 'S'(支持) / 'N'(不支持) / 'E'(错误) 都是 postgres 在说话。
		return portProbe{send: []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}, expect: []string{"S", "N", "E"}}, true
	case "mssql":
		// TDS PRELOGIN（最小体），应答首字节 0x04。
		return portProbe{send: []byte{0x12, 0x01, 0x00, 0x2f, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x06, 0x01, 0x00, 0x1b, 0x00, 0x01, 0x02, 0x00, 0x1c, 0x00, 0x01, 0x03, 0x00, 0x1d, 0x00, 0x00, 0xff, 0x0e, 0x00, 0x07, 0xd0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, expect: []string{"04"}, hex: true}, true
	case "mongodb", "mongodb-alt":
		// OP_QUERY isMaster，应答为 OP_REPLY：opcode(4 字节) 在偏移 12 处，值为 1。
		return portProbe{send: buildMongoIsMaster(), expect: []string{"00000001"}, hex: true, hexOffset: 12}, true
	case "rdp":
		// X.224 Connection Request，应答以 0x03 0x00 开头。
		return portProbe{send: []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}, expect: []string{"0300"}, hex: true}, true
	case "smb":
		// NetBIOS Session Request + SMB1 Negotiate，应答含 "SMB"。
		return portProbe{send: buildSMBNegotiate(), expect: []string{"SMB"}}, true
	case "elasticsearch", "couchdb", "docker", "kubernetes", "etcd":
		return portProbe{send: []byte("GET / HTTP/1.0\r\nHost: verify\r\nUser-Agent: jingwei-verify\r\n\r\n"), expect: []string{"HTTP/"}}, true
	case "mysql", "oracle":
		// 服务端先发握手包：被动读不到就说明对端不是它。
		// expect 里放一个空串，匹配循环才会走「只要求有服务端首包」分支；
		// 空切片会让循环一次都不进，直接落到「应答与协议不符」。
		return portProbe{expect: []string{""}}, true
	default:
		return portProbe{}, false
	}
}

func buildMongoIsMaster() []byte {
	doc := []byte(`{"isMaster":1,"helloOk":true}`)
	// OP_QUERY: header(16) + flags(4) + ns("admin.$cmd\0") + skip(4) + return(4) + doc
	ns := []byte("admin.$cmd\x00")
	body := make([]byte, 0, 4+len(ns)+8+len(doc))
	body = append(body, 0, 0, 0, 0) // flags
	body = append(body, ns...)
	body = append(body, 0, 0, 0, 0) // numberToSkip
	body = append(body, 0, 0, 0, 1) // numberToReturn
	body = append(body, doc...)
	total := 16 + len(body)
	out := make([]byte, 0, total)
	out = append(out, byte(total>>24), byte(total>>16), byte(total>>8), byte(total))
	out = append(out, 0, 0, 0, 1) // requestID
	out = append(out, 0, 0, 0, 0) // responseTo
	out = append(out, 0, 0, 0, 4) // opCode OP_QUERY
	out = append(out, body...)
	return out
}

func buildSMBNegotiate() []byte {
	// SMB1 Negotiate Protocol Request（NT LM 0.12 之外再带一个空 dialect 即可）。
	smb := []byte{
		0xff, 'S', 'M', 'B', 0x72, // header: protocol + command
		0x00, 0x00, 0x00, 0x00, // status
		0x18, 0x53, 0xc0, 0x00, // flags
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // pid/uid/mid
		0x00,       // word count
		0x62, 0x00, // byte count
		0x02, 'N', 'T', ' ', 'L', 'M', ' ', '0', '.', '1', '2', 0x00,
		0x02, 'S', 'M', 'B', ' ', '2', '.', '0', '0', '2', 0x00,
	}
	nb := []byte{0x00, 0x00, byte(len(smb))}
	return append(nb, smb...)
}

// VerifyPortService 对单个端口做协议级核验，返回是否确认与证据描述。
func VerifyPortService(ctx context.Context, ip string, port int, service string, timeout time.Duration) (bool, string) {
	probe, ok := probeFor(service)
	if !ok {
		return false, "无对应协议的核验方式"
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	// tryOnce 建连、（按需）发探测包、读一个首包。
	tryOnce := func() (int, []byte, string) {
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
		if err != nil {
			return 0, nil, "连接失败：" + err.Error()
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))

		if len(probe.send) > 0 {
			if _, err := conn.Write(probe.send); err != nil {
				return 0, nil, "探测包发送失败：" + err.Error()
			}
		}
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		return n, buf[:n], ""
	}
	n, got, dialErr := tryOnce()
	if n == 0 && dialErr == "" && len(probe.send) == 0 {
		// 服务端先说话的协议（mysql/oracle）在端口扫描风暴后偶发首包静默
		// （实测 MariaDB：TCP 可连但 3s 内 0 字节，重连即恢复）。新开一条
		// 连接再读一次，避免把真实服务误判成「仅 TCP 可连」而丢掉暴露发现。
		n, got, dialErr = tryOnce()
	}
	if dialErr != "" {
		return false, dialErr
	}
	if n == 0 {
		return false, "无任何协议应答（仅 TCP 可连）"
	}
	if probe.hex {
		for _, want := range probe.expect {
			half := len(want) / 2
			if half == 0 {
				continue
			}
			if probe.hexOffset+half <= len(got) {
				seg := fmt.Sprintf("%x", got[probe.hexOffset:probe.hexOffset+half])
				if seg == strings.ToLower(want) {
					return true, fmt.Sprintf("协议应答确认（偏移 %d 处命中 %s）", probe.hexOffset, want)
				}
				continue
			}
			// 应答比期望短：退化为整段包含匹配，避免误判为确认。
		}
		return false, fmt.Sprintf("应答与协议不符（hex=%s）", truncate(fmt.Sprintf("%x", got), 32))
	}
	text := string(got)
	for _, want := range probe.expect {
		if want == "" {
			// 只要求有服务端首包（mysql/oracle 等）。
			return true, "收到服务端首包 " + truncate(text, 40)
		}
		if strings.Contains(text, want) {
			return true, "协议应答确认（命中 " + want + "）"
		}
	}
	return false, "应答与协议不符：" + truncate(text, 40)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// VerifyOpenPorts 对「没有 banner、也没有 TLS」的开放端口补做协议核验，
// 结果写回 PortFinding.Verified / VerifyDetail。返回确认与未确认的数量。
func VerifyOpenPorts(ctx context.Context, open []PortFinding, concurrency int, timeout time.Duration, logf func(string, ...any)) (confirmed, unconfirmed int) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if concurrency <= 0 {
		concurrency = 50
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for i := range open {
		pf := &open[i]
		// 被动指纹已经拿到 banner 或 TLS 的，本身就是协议证据。
		if pf.Banner != "" || len(pf.BannerRaw) > 0 || pf.TLS {
			pf.Verified = true
			pf.VerifyDetail = "被动指纹已取得 banner/TLS 证据"
			mu.Lock()
			confirmed++
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(pf *PortFinding) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			ok, detail := VerifyPortService(ctx, pf.IP, pf.Port, pf.Service, timeout)
			mu.Lock()
			pf.Verified = ok
			pf.VerifyDetail = detail
			if ok {
				confirmed++
			} else {
				unconfirmed++
			}
			mu.Unlock()
		}(pf)
	}
	wg.Wait()
	logf("端口协议核验：确认 %d 个，仅 TCP 可连（未获协议证据）%d 个", confirmed, unconfirmed)
	return confirmed, unconfirmed
}
