package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Domren/jingwei/honeydetect"
	"github.com/Domren/jingwei/internal/httpc"
)

// PortFinding is one open TCP port with optional passive fingerprint data.
type PortFinding struct {
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
	// Product 是被动 banner 识别出的具体产品，识别不出留空。
	Product string `json:"product,omitempty"`
	Banner  string `json:"banner,omitempty"`
	// BannerRaw carries the unmodified bytes read from the port; it is never
	// persisted as JSON, only used to build the report's raw protocol packet.
	BannerRaw []byte `json:"-"`
	TLS       bool   `json:"tls,omitempty"`
	CertCN    string `json:"cert_cn,omitempty"`
	// Verified 表示该端口拿到了协议级证据（banner / TLS / 主动探测应答）。
	// 只有 TCP 可连、没有协议应答的端口 Verified=false，不应据此生成「服务对外暴露」发现。
	Verified     bool   `json:"verified,omitempty"`
	VerifyDetail string `json:"verify_detail,omitempty"`
}

// WebService is one reachable HTTP(S) service discovered during the scan.
type WebService struct {
	URL           string   `json:"url"`
	Host          string   `json:"host"`
	IP            string   `json:"ip"`
	Port          int      `json:"port"`
	Scheme        string   `json:"scheme"`
	StatusCode    int      `json:"status_code"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	Technologies  []string `json:"technologies"`
	ContentLength int64    `json:"content_length"`
}

// DiscoverOptions controls the port/probe phase.
type DiscoverOptions struct {
	Ports       string
	Concurrency int
	Timeout     time.Duration
	// PortTimeout 端口探测超时（默认 1s），与 Timeout（HTTP 探测 5s）分离。
	PortTimeout time.Duration
	// MaxProbes caps HTTP probe candidates；<=0 表示不设上限。
	MaxProbes int
	// MaxPortChecks caps the IP x port cross product；<=0 表示不设上限。
	MaxPortChecks int
	// MaxHosts caps resolved IPs；<=0 表示不设上限。
	MaxHosts int
	// HoneypotPortThreshold：单 IP 开放端口数超过该值（或等于全部被扫端口）即判蜜罐；
	// <=0 表示只按「全端口开放」判定。
	HoneypotPortThreshold int
	// Proxy routes port connects and HTTP probes through a proxy (http/https or
	// socks5), so a scan can reach hosts that only the pivot can see.
	Proxy string
	// Logf receives human-readable progress messages.
	Logf func(format string, args ...any)
}

// DiscoverResult is the output of asset discovery.
type DiscoverResult struct {
	Resolved *Resolved     `json:"resolved"`
	Ports    []PortFinding `json:"ports"`
	Services []WebService  `json:"services"`
	PortList []int         `json:"-"`
	// Honeypots 记录被判为蜜罐的 IP 及其开放端口数（后续扫描跳过）。
	Honeypots map[string]int `json:"honeypots,omitempty"`
	// HoneypotScores 记录被判蜜罐的 IP 的评分依据，便于复核判定是否合理。
	HoneypotScores map[string]honeydetect.Score `json:"honeypot_scores,omitempty"`
}

// Discover resolves targets, scans TCP ports and probes HTTP services.
func Discover(ctx context.Context, targets []Target, opts DiscoverOptions) (*DiscoverResult, error) {
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ports, err := ParsePortSpec(opts.Ports)
	if err != nil {
		return nil, err
	}
	resolved, err := Resolve(ctx, targets, opts.MaxHosts)
	if err != nil {
		return nil, err
	}
	logf("解析目标：%d 个 IP、%d 个域名、%d 个固定 URL", len(resolved.IPs), len(resolved.Domains), len(resolved.FixedURLs))

	if opts.MaxPortChecks > 0 && len(resolved.IPs)*len(ports) > opts.MaxPortChecks {
		return nil, fmt.Errorf("端口扫描量过大：%d 个 IP × %d 个端口 = %d 次探测，上限 %d；请缩小目标范围或减少端口",
			len(resolved.IPs), len(ports), len(resolved.IPs)*len(ports), opts.MaxPortChecks)
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 200
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 900 * time.Millisecond
	}
	portTimeout := opts.PortTimeout
	if portTimeout <= 0 {
		portTimeout = 1 * time.Second // 端口探测默认 1s，大部分关闭端口 200ms 拒绝
	}
	proxy, err := NormalizeProxyURL(opts.Proxy)
	if err != nil {
		return nil, err
	}
	dial, err := ProxyDialFunc(proxy, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if proxy != "" {
		logf("经代理 %s 扫描端口与 Web 服务", proxy)
	}
	open, err := scanPortsWithDial(ctx, resolved.IPs, ports, concurrency, portTimeout, dial, func(done, total int) {
		if done == total || done%500 == 0 {
			logf("端口扫描进度 %d/%d", done, total)
		}
	})
	if err != nil {
		return nil, err
	}
	logf("端口扫描完成：开放 %d 个端口", len(open))

	// 蜜罐识别：端口维度初筛 → 采样取证 → 签名维度 → 综合判定。
	// 端口数量只是弱信号，单独命中不会定性——必须有 banner/header/body 特征佐证，
	// 否则真实的大型网关、CDN 节点会被误判并跳过探测。
	honeypots, honeypotScores := classifyHoneypotCandidates(ctx, open, len(ports), opts.HoneypotPortThreshold, dial, logf)
	probeOpen := open
	if len(honeypots) > 0 {
		filtered := make([]PortFinding, 0, len(open))
		for _, pf := range open {
			if _, bad := honeypots[pf.IP]; !bad {
				filtered = append(filtered, pf)
			}
		}
		probeOpen = filtered
	}

	prober := NewProberWithProxy(10*time.Second, proxy)
	services := probeAll(ctx, resolved, probeOpen, prober, opts.MaxProbes, logf)
	logf("HTTP 探测完成：发现 %d 个 Web 服务", len(services))
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Classify the remaining non-HTTP ports passively (banner + TLS), then give
	// HTTP/TLS-ish ports a second HTTP probe. This finds web apps on odd ports
	// without blindly sending GET requests to every open service.
	fingerprints := FingerprintPorts(ctx, probeOpen, CoveredServicePorts(services, resolved.DomainsByIP), logf)
	applyFingerprints(probeOpen, fingerprints)

	// 用已采集的 banner 复核蜜罐特征：覆盖「端口数正常、但 banner 暴露蜜罐」的那一类
	// （典型如只开 22 的 Cowrie）。探测已经做完，这里只影响资产标记与后续扫描是否跳过。
	for ip, score := range scoreBannersForHoneypot(fingerprints, honeypotScores) {
		if honeydetect.IsLikelyHoneypot(score) {
			honeypots[ip] = countOpenPorts(open, ip)
			honeypotScores[ip] = score
			logf("banner 复核判定蜜罐：%s 评分 %.2f（%s）", ip, score.Value, honeydetect.Summary(score))
		}
	}
	// 被动指纹之后补一次协议级核验：只有 TCP 可连、对端不说话的不算服务暴露。
	VerifyOpenPorts(ctx, probeOpen, 50, 3*time.Second, logf)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	extra := probeExtraPorts(ctx, resolved, probeOpen, fingerprints, services, opts.MaxProbes, proxy, logf)
	if len(extra) > 0 {
		services = append(services, extra...)
		sort.Slice(services, func(i, j int) bool { return services[i].URL < services[j].URL })
		logf("补充 HTTP 探测：在非 Web 端口新增 %d 个 Web 服务", len(extra))
	}
	return &DiscoverResult{
		Resolved:       resolved,
		Ports:          open,
		Services:       services,
		PortList:       ports,
		Honeypots:      honeypots,
		HoneypotScores: honeypotScores,
	}, nil
}

// countOpenPorts 统计某个 IP 的开放端口数。
func countOpenPorts(open []PortFinding, ip string) int {
	n := 0
	for _, pf := range open {
		if pf.IP == ip {
			n++
		}
	}
	return n
}

// applyFingerprints copies passive fingerprint data back onto the open-port list
// so persisted IP assets carry service names, banners and TLS certificates.
func applyFingerprints(open []PortFinding, fps map[string]ServiceFingerprint) {
	for i := range open {
		fp, ok := fps[fingerprintKey(open[i].IP, open[i].Port)]
		if !ok {
			continue
		}
		if fp.Service != "" {
			open[i].Service = fp.Service
		}
		open[i].Product = fp.Product
		open[i].Banner = fp.Banner
		open[i].BannerRaw = fp.BannerRaw
		open[i].TLS = fp.TLS
		open[i].CertCN = fp.CertCN
	}
}

// probeExtraPorts HTTP-probes non-web ports whose fingerprint allows it. Domain
// (vhost) URLs are tried before the bare IP, mirroring probeAll.
func probeExtraPorts(ctx context.Context, res *Resolved, open []PortFinding, fps map[string]ServiceFingerprint,
	services []WebService, maxProbes int, proxy string, logf func(string, ...any)) []WebService {
	covered := CoveredServicePorts(services, res.DomainsByIP)
	type candidate struct {
		ip   string
		port int
		urls []string
	}
	candidates := []candidate{}
	for _, pf := range open {
		if covered[fingerprintKey(pf.IP, pf.Port)] {
			continue
		}
		// P2 2026-12-17: 覆盖非标准端口上的 HTTP(S) 系统（如 https://1.2.3.4:1234）。
		// 旧口径要求指纹存在且未被判 definitelyNotHTTP 才探测；指纹失败（TLS 握手
		// 超时、banner 静默、端口只在 HTTPS 上说话）时该端口就被漏掉，只登记成
		// unknown 服务资产。新口径：只要指纹没有【明确】判成非 HTTP 协议，就一律
		// 试 HTTP+HTTPS 双协议；同时对无指纹端口按 TLS 证据决定顺序。
		fp, ok := fps[fingerprintKey(pf.IP, pf.Port)]
		svcLabel, tlsHint := "", false
		if ok {
			svcLabel, tlsHint = fp.Service, fp.TLS
			if definitelyNotHTTP(svcLabel) {
				continue
			}
		}
		schemes := schemeOrder(pf.Port)
		if tlsHint || !ok {
			// 有 TLS 证据或完全没指纹 → 先 HTTPS 后 HTTP，二者都试。
			schemes = []string{"https", "http"}
		}
		hosts := res.DomainsByIP[pf.IP]
		if len(hosts) == 0 {
			hosts = []string{pf.IP}
		}
		urls := make([]string, 0, len(hosts)*len(schemes))
		for _, scheme := range schemes {
			for _, host := range hosts {
				urls = append(urls, buildURL(scheme, host, pf.Port))
			}
			if hosts[0] != pf.IP {
				urls = append(urls, buildURL(scheme, pf.IP, pf.Port))
			}
		}
		candidates = append(candidates, candidate{ip: pf.IP, port: pf.Port, urls: urls})
	}
	if len(candidates) == 0 {
		return nil
	}
	if maxProbes > 0 && len(candidates) > maxProbes {
		logf("非 Web 端口 HTTP 探测候选 %d 个，超过上限 %d，已截断", len(candidates), maxProbes)
		candidates = candidates[:maxProbes]
	}
	prober := NewProberWithProxy(4*time.Second, proxy)
	type result struct {
		svc *WebService
	}
	results := make(chan result, len(candidates))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, c := range candidates {
		c := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			for _, u := range c.urls {
				svc, err := prober.Probe(ctx, u, c.ip)
				if err == nil && svc != nil {
					results <- result{svc: svc}
					return
				}
				if ctx.Err() != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	close(results)
	out := []WebService{}
	for r := range results {
		if r.svc != nil {
			out = append(out, *r.svc)
		}
	}
	return out
}

// definitelyNotHTTP lists banner-identified protocols that never speak HTTP on
// the same port, so the extra probe pass does not bother them.
func definitelyNotHTTP(service string) bool {
	switch service {
	case "ssh", "ssh-alt", "ftp", "smtp", "smtps", "pop3", "pop3s", "imap", "imaps",
		"rdp", "vnc", "vnc-alt", "mysql", "postgresql", "mssql", "oracle",
		"redis", "mongodb", "mongodb-alt", "memcached", "amqp", "mqtt", "telnet",
		"smb", "dns", "etcd", "etcd-peer", "zookeeper", "kafka", "cassandra",
		"cassandra-thrift", "nfs", "iscsi", "ldap", "ldaps", "winrm", "winrm-tls",
		"rpcbind", "netbios", "adb", "pptp", "svn", "rsync", "socks", "kerberos",
		"rmi", "epmd", "activemq-openwire", "hdfs", "kubelet", "zabbix":
		return true
	}
	return false
}

// ScanPorts performs a TCP connect scan over the cross product of ips and ports.
func ScanPorts(ctx context.Context, ips []string, ports []int, concurrency int, timeout time.Duration, progress func(done, total int)) ([]PortFinding, error) {
	return scanPortsWithDial(ctx, ips, ports, concurrency, timeout, nil, progress)
}

// scanPortsWithDial is ScanPorts with an optional dial override. A non-nil dial
// sends every connect through a proxy, which is how a scan reaches hosts that
// are only routable from the pivot.
func scanPortsWithDial(ctx context.Context, ips []string, ports []int, concurrency int, timeout time.Duration,
	dial func(ctx context.Context, network, addr string) (net.Conn, error), progress func(done, total int)) ([]PortFinding, error) {
	if concurrency <= 0 {
		concurrency = 200
	}
	if concurrency > 500 {
		concurrency = 500
	}
	if timeout <= 0 {
		timeout = 900 * time.Millisecond
	}
	total := len(ips) * len(ports)
	if total == 0 {
		return []PortFinding{}, nil
	}
	type job struct {
		ip   string
		port int
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var wg sync.WaitGroup
	open := []PortFinding{}
	done := 0
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := net.Dialer{Timeout: timeout}
			dialConn := func(ctx context.Context, addr string) (net.Conn, error) {
				if dial != nil {
					return dial(ctx, "tcp", addr)
				}
				return dialer.DialContext(ctx, "tcp", addr)
			}
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				conn, err := dialConn(ctx, net.JoinHostPort(j.ip, fmt.Sprintf("%d", j.port)))
				if err == nil {
					_ = conn.Close()
					mu.Lock()
					open = append(open, PortFinding{IP: j.ip, Port: j.port, Service: PortLabel(j.port)})
					mu.Unlock()
				}
				mu.Lock()
				done++
				n := done
				mu.Unlock()
				if progress != nil && (n == total || n%200 == 0) {
					progress(n, total)
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range ips {
			for _, port := range ports {
				select {
				case <-ctx.Done():
					return
				case jobs <- job{ip: ip, port: port}:
				}
			}
		}
	}()
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Slice(open, func(i, j int) bool {
		if open[i].IP != open[j].IP {
			return open[i].IP < open[j].IP
		}
		return open[i].Port < open[j].Port
	})
	return open, nil
}

// Prober is a reusable HTTP client for web fingerprinting.
type Prober struct {
	client       *http.Client
	cacheMu      sync.Mutex
	faviconCache map[string]faviconCacheEntry
}

type faviconCacheEntry struct {
	mmh3 int32
	md5  string
	ok   bool
}

const (
	probeUserAgent                  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36"
	faviconFetchTechThreshold       = 5
	faviconFetchTimeout             = 3 * time.Second
	faviconMaxBytes           int64 = 1 << 20
)

// NewProber builds a prober that follows same-host redirects and ignores TLS
// certificate errors (targets are frequently self-signed).
func NewProber(timeout time.Duration) *Prober {
	return NewProberWithProxy(timeout, "")
}

// NewProberWithProxy is NewProber with every request routed through the proxy.
func NewProberWithProxy(timeout time.Duration, proxy string) *Prober {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	if proxy = strings.TrimSpace(proxy); proxy != "" {
		if u, err := url.Parse(proxy); err == nil && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &Prober{
		// 出口统一走 httpc：探测请求同样要进任务窗口缓冲，否则「探测到但没证据」
		// 又会成为无法复现的结论。
		client: httpc.WrapClient(&http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}),
		faviconCache: map[string]faviconCacheEntry{},
	}
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// Probe fetches one URL and extracts status, title, server and technologies.
func (p *Prober) Probe(ctx context.Context, rawURL, ip string) (*WebService, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	u, _ := url.Parse(rawURL)
	port := 80
	scheme := "http"
	if u != nil {
		scheme = u.Scheme
		if u.Port() != "" {
			fmt.Sscanf(u.Port(), "%d", &port)
		} else if scheme == "https" {
			port = 443
		}
	}
	bodyStr := string(body)
	title := ""
	if m := reTitle.FindStringSubmatch(bodyStr); len(m) == 2 {
		title = strings.TrimSpace(decodeEntities(m[1]))
	}
	if title == "" {
		if t := resp.Header.Get("X-Page-Title"); t != "" {
			title = t
		}
	}
	hits := detectPageHits(resp.Header, bodyStr, rawURL)
	if len(finalizeTechHits(hits)) < faviconFetchTechThreshold {
		if mmh3, md5Hex, ok := p.fetchFaviconHashes(ctx, rawURL); ok {
			hits = append(hits, detectFaviconHits(mmh3, md5Hex)...)
		}
	}
	svc := &WebService{
		URL:           rawURL,
		Host:          req.URL.Host,
		IP:            ip,
		Port:          port,
		Scheme:        scheme,
		StatusCode:    resp.StatusCode,
		Title:         title,
		Server:        resp.Header.Get("Server"),
		Technologies:  finalizeTechHits(hits),
		ContentLength: int64(len(body)),
	}
	if resp.ContentLength >= 0 {
		svc.ContentLength = resp.ContentLength
	}
	return svc, nil
}

func (p *Prober) fetchFaviconHashes(ctx context.Context, rawURL string) (int32, string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return 0, "", false
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	p.cacheMu.Lock()
	if entry, ok := p.faviconCache[origin]; ok {
		p.cacheMu.Unlock()
		return entry.mmh3, entry.md5, entry.ok
	}
	p.cacheMu.Unlock()

	entry := p.downloadFaviconHashes(ctx, origin)
	p.cacheMu.Lock()
	p.faviconCache[origin] = entry
	p.cacheMu.Unlock()
	return entry.mmh3, entry.md5, entry.ok
}

func (p *Prober) downloadFaviconHashes(ctx context.Context, origin string) faviconCacheEntry {
	reqCtx, cancel := context.WithTimeout(ctx, faviconFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, origin+"/favicon.ico", nil)
	if err != nil {
		return faviconCacheEntry{}
	}
	req.Header.Set("User-Agent", probeUserAgent)
	resp, err := p.client.Do(req)
	if err != nil {
		return faviconCacheEntry{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return faviconCacheEntry{}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, faviconMaxBytes))
	if err != nil || len(data) == 0 {
		return faviconCacheEntry{}
	}
	mmh3, md5Hex := faviconHashes(data)
	return faviconCacheEntry{mmh3: mmh3, md5: md5Hex, ok: true}
}

func decodeEntities(s string) string {
	r := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ")
	return r.Replace(s)
}

type probeCandidate struct {
	url string
	ip  string
}

func probeAll(ctx context.Context, res *Resolved, open []PortFinding, p *Prober, maxProbes int, logf func(string, ...any)) []WebService {
	unlimited := maxProbes <= 0
	// Fixed URLs (explicit http/https targets) always get probed.
	candidates := []probeCandidate{}
	seen := map[string]bool{}
	for _, u := range res.FixedURLs {
		ip := ""
		if parsed, err := url.Parse(u); err == nil {
			if parsedIP := net.ParseIP(parsed.Hostname()); parsedIP != nil {
				ip = parsedIP.String()
			}
		}
		if !seen[u] {
			seen[u] = true
			candidates = append(candidates, probeCandidate{url: u, ip: ip})
		}
	}

	openSet := map[string]map[int]bool{}
	for _, pf := range open {
		if openSet[pf.IP] == nil {
			openSet[pf.IP] = map[int]bool{}
		}
		openSet[pf.IP][pf.Port] = true
	}

	// Domain candidates first (virtual host), IP fallback only when no domain
	// probe on that IP:port succeeds.
	domainTried := map[string]bool{}
	for _, ip := range res.IPs {
		domains := res.DomainsByIP[ip]
		for port := range openSet[ip] {
			if !IsWebPort(port) {
				continue
			}
			for _, scheme := range schemeOrder(port) {
				if len(domains) == 0 {
					u := buildURL(scheme, ip, port)
					key := u + "|" + ip
					if !seen[key] {
						seen[key] = true
						candidates = append(candidates, probeCandidate{url: u, ip: ip})
					}
					continue
				}
				for _, domain := range domains {
					u := buildURL(scheme, domain, port)
					key := u + "|" + ip
					if !seen[key] {
						seen[key] = true
						candidates = append(candidates, probeCandidate{url: u, ip: ip})
						domainTried[fmt.Sprintf("%s|%d", ip, port)] = true
					}
				}
			}
		}
	}

	if !unlimited && len(candidates) > maxProbes {
		logf("HTTP 探测候选 %d 个，超过上限 %d，已截断；请缩小目标或端口范围", len(candidates), maxProbes)
		candidates = candidates[:maxProbes]
	}

	type result struct {
		svc *WebService
		key string
	}
	results := make(chan result, len(candidates))
	sem := make(chan struct{}, 24)
	var wg sync.WaitGroup
	for _, c := range candidates {
		c := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			svc, err := p.Probe(ctx, c.url, c.ip)
			if err != nil {
				return
			}
			results <- result{svc: svc, key: c.url}
		}()
	}
	wg.Wait()
	close(results)

	byURL := map[string]WebService{}
	for r := range results {
		if r.svc == nil {
			continue
		}
		if prev, ok := byURL[r.key]; !ok || len(r.svc.Technologies) > len(prev.Technologies) {
			byURL[r.key] = *r.svc
		}
	}

	// IP fallback for web ports where domain probing produced nothing.
	fallbackBudget := maxProbes
	if unlimited {
		fallbackBudget = 1 << 30
	}
	for _, ip := range res.IPs {
		if fallbackBudget <= 0 {
			break
		}
		if len(res.DomainsByIP[ip]) == 0 {
			continue
		}
		for port := range openSet[ip] {
			if fallbackBudget <= 0 {
				break
			}
			if !IsWebPort(port) {
				continue
			}
			key := fmt.Sprintf("%s|%d", ip, port)
			if !domainTried[key] {
				continue
			}
			portOK := false
			for u := range byURL {
				if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" && parsed.Port() == fmt.Sprintf("%d", port) {
					if containsFold(res.DomainsByIP[ip], parsed.Hostname()) {
						portOK = true
						break
					}
				}
			}
			if portOK {
				continue
			}
			for _, scheme := range schemeOrder(port) {
				u := buildURL(scheme, ip, port)
				if seen[u+"|"+ip] {
					continue
				}
				fallbackBudget--
				svc, err := p.Probe(ctx, u, ip)
				if err == nil && svc != nil {
					seen[u+"|"+ip] = true
					byURL[u] = *svc
					break
				}
				if fallbackBudget <= 0 {
					break
				}
			}
		}
	}

	out := make([]WebService, 0, len(byURL))
	for _, svc := range byURL {
		out = append(out, svc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

func schemeOrder(port int) []string {
	switch port {
	case 443, 4443, 8443, 9043, 9443:
		return []string{"https", "http"}
	default:
		return []string{"http", "https"}
	}
}

// StripHostPort 去掉 host 里可能已经带着的端口段。
//
// 历史脏数据里出现过 host 字段自带端口（host:port）的情况，此时再拼一次端口就会写出
// http://host:port:port 这种 URL——资产页看着像正常地址，实际请求会直接失败，
// 而且只能靠人工比对才发现。拼接前统一归一化，成本极低。
// 裸 IPv6（2001:db8::1）拆不动，原样返回，不会被误伤。
func StripHostPort(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return h
	}
	if bare, _, err := net.SplitHostPort(h); err == nil && bare != "" {
		return bare
	}
	return h
}

func buildURL(scheme, host string, port int) string {
	host = StripHostPort(host)
	defaultPort := (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
	if defaultPort {
		return scheme + "://" + host + "/"
	}
	return fmt.Sprintf("%s://%s:%d/", scheme, host, port)
}
