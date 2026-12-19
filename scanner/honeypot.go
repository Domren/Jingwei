package scanner

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Domren/jingwei/honeydetect"
)

const (
	// honeypotSampleMaxPorts 单个可疑 IP 的采样端口数上限。
	// 采样只为拿到签名判据，不需要覆盖全部开放端口——端口数异常的 IP 动辄上千个，
	// 全量取证既慢又会在蜜罐上留下过多足迹。
	honeypotSampleMaxPorts = 12

	// honeypotSampleBytes 单次采样读取的字节上限。
	honeypotSampleBytes = 4096

	honeypotSampleTimeout = 3 * time.Second

	// honeypotSampleConcurrency 单个 IP 内的采样并发数。
	honeypotSampleConcurrency = 6

	// honeypotPortSuspect 端口维度达到该值才值得花代价采样取证。
	honeypotPortSuspect = 0.2
)

// samplePortEvidence 对一个端口取证：先被动读 banner，再发一次 HTTP 请求拿响应头与正文。
//
// 为什么要主动发一次请求：多数蜜罐特征在 HTTP 响应里（Server 头、登录页、报错页），
// 纯被动读 banner 只能覆盖服务端先说话的协议（SSH/FTP/SMTP）。
// 这里发的只是最普通的 GET /，与正常资产测绘的探测没有区别，不会额外暴露意图。
func samplePortEvidence(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error),
	ip string, port int) (banner, headers, body string) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))

	// 1) 被动读：服务端先说话的协议直接给 banner。
	if b := readBannerWithDial(ctx, dial, addr); b != "" {
		banner = b
	}

	// 2) 主动取：HTTP 响应头与正文。
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return banner, "", ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(honeypotSampleTimeout))

	req := "GET / HTTP/1.1\r\nHost: " + ip + "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return banner, "", ""
	}
	raw, err := io.ReadAll(io.LimitReader(conn, honeypotSampleBytes))
	if err != nil || len(raw) == 0 {
		return banner, "", ""
	}
	text := string(raw)
	if i := strings.Index(text, "\r\n\r\n"); i >= 0 {
		headers, body = text[:i], text[i+4:]
	} else if i := strings.Index(text, "\n\n"); i >= 0 {
		headers, body = text[:i], text[i+2:]
	} else {
		// 没有分隔符：多半不是 HTTP，整段当 banner 追加。
		if banner == "" {
			banner = text
		}
	}
	return banner, headers, body
}

// readBannerWithDial 与 fingerprint.go 的 readBanner 行为一致，但走给定拨号函数，
// 以便经代理采样。
func readBannerWithDial(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), addr string) string {
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(bannerReadTimeout))
	buf := make([]byte, bannerMaxBytes)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// sampleHostEvidence 对一个 IP 的若干端口采样，汇总成一份 honeydetect 输入。
//
// 端口并发采样：单个端口最坏要等 banner 超时 + HTTP 超时（约 3.7 秒），
// 串行采 12 个端口会让每个可疑 IP 卡 40 多秒，扫描直接慢下来。
func sampleHostEvidence(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error),
	ip string, ports []int) honeydetect.Input {
	if len(ports) > honeypotSampleMaxPorts {
		// 采样端口按端口号均匀抽取，避免只取到连续的一段。
		step := len(ports) / honeypotSampleMaxPorts
		if step < 1 {
			step = 1
		}
		picked := make([]int, 0, honeypotSampleMaxPorts)
		for i := 0; i < len(ports) && len(picked) < honeypotSampleMaxPorts; i += step {
			picked = append(picked, ports[i])
		}
		ports = picked
	}

	type sample struct {
		banner, headers, body string
	}
	results := make([]sample, len(ports))
	var wg sync.WaitGroup
	sem := make(chan struct{}, honeypotSampleConcurrency)
	for i, port := range ports {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx, p int) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			b, h, bd := samplePortEvidence(ctx, dial, ip, p)
			results[idx] = sample{banner: b, headers: h, body: bd}
		}(i, port)
	}
	wg.Wait()

	var banner, headers, body strings.Builder
	for _, s := range results {
		if s.banner != "" {
			banner.WriteString(s.banner)
			banner.WriteString("\n")
		}
		if s.headers != "" {
			headers.WriteString(s.headers)
			headers.WriteString("\n")
		}
		if s.body != "" {
			body.WriteString(s.body)
			body.WriteString("\n")
		}
	}
	return honeydetect.Input{
		Banner:  banner.String(),
		Headers: headers.String(),
		Body:    body.String(),
	}
}

// scoreHostEvidence 用静态签名库给一份取证数据评分。
func scoreHostEvidence(in honeydetect.Input) honeydetect.Score {
	return honeydetect.Detect(in)
}

// classifyHoneypotCandidates 端口维度初筛 → 采样取证 → 签名维度 → 综合判定。
//
// 返回被判为蜜罐的 IP 及其开放端口数；端口维度干净的目标不采样，直接放行。
// 注意：端口维度只是初筛条件，不是最终结论——只有综合评分越过
// likely_honeypot 才会被标记，端口多但服务特征正常的真实主机不会被误伤。
func classifyHoneypotCandidates(ctx context.Context, open []PortFinding, scannedPorts, tooManyThreshold int,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
	logf func(string, ...any)) (map[string]int, map[string]honeydetect.Score) {

	portsByIP := map[string][]int{}
	for _, pf := range open {
		portsByIP[pf.IP] = append(portsByIP[pf.IP], pf.Port)
	}

	honeypots := map[string]int{}
	scores := map[string]honeydetect.Score{}

	for ip, ports := range portsByIP {
		if ctx.Err() != nil {
			break
		}
		distinct := honeydetect.DistinctPorts(ports)
		profile := honeydetect.PortProfile{
			OpenPorts:        distinct,
			ScannedPorts:     scannedPorts,
			TooManyThreshold: tooManyThreshold,
		}
		portScore := honeydetect.DetectPorts(profile)
		if portScore.Value < honeypotPortSuspect {
			continue
		}

		evidence := sampleHostEvidence(ctx, dial, ip, distinct)
		staticScore := scoreHostEvidence(evidence)
		merged := honeydetect.MergeScores(portScore, staticScore)
		scores[ip] = merged

		if honeydetect.IsLikelyHoneypot(merged) {
			honeypots[ip] = len(distinct)
			logf("判定蜜罐：%s 开放 %d 个端口，评分 %.2f（%s）",
				ip, len(distinct), merged.Value, honeydetect.Summary(merged))
		} else {
			logf("端口可疑但未定性：%s 开放 %d 个端口，评分 %.2f，按正常资产继续探测",
				ip, len(distinct), merged.Value)
		}
	}
	return honeypots, scores
}

// scoreBannersForHoneypot 用已采集的 banner 复核蜜罐特征。
//
// 覆盖端口维度漏掉的那一类：只开两三个端口的蜜罐（典型如只开 22 的 Cowrie）
// 端口维度完全正常，但 banner 会暴露产品。资产测绘本来就会给所有非 HTTP 端口
// 读 banner，这里只是把已经拿到的数据再过一遍签名库，不产生额外流量。
func scoreBannersForHoneypot(fps map[string]ServiceFingerprint, already map[string]honeydetect.Score) map[string]honeydetect.Score {
	out := map[string]honeydetect.Score{}
	banners := map[string]*strings.Builder{}
	for _, fp := range fps {
		if fp.Banner == "" {
			continue
		}
		b, ok := banners[fp.IP]
		if !ok {
			b = &strings.Builder{}
			banners[fp.IP] = b
		}
		b.WriteString(fp.Banner)
		b.WriteString("\n")
	}
	for ip, b := range banners {
		if _, done := already[ip]; done {
			continue // 采样阶段已经判过，不覆盖
		}
		score := honeydetect.Detect(honeydetect.Input{Banner: b.String()})
		if score.Value > 0 {
			out[ip] = score
		}
	}
	return out
}
