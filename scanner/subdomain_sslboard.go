package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SSLBoard 证书透明度子域名源（2026-12-17）。
//
// SSLBoard（sslboard.com）是一个 TLS 审计服务，但它公开了一个未文档化的免费接口：
//
//	GET https://sslboard.com/api/subdomains?domain=X
//
// 返回从 CT 日志聚合的子域名树 {hostname, hostname_count, children}。
//
// 为什么加它：
//   - 国内直连可达（Cloudflare CDN），无需代理
//   - 数据量比 certspotter 大（实测 baidu.com 335 个、github.com 58 个）
//   - 30 天缓存（Cache-Control max-age=2592000），热门域亚秒响应
//   - 作为第三源，在 crt.sh(429/502) 与 certspotter(限流) 都失败时兜底
//
// 注意：冷门/大域可能很慢（实测 github.com 冷缓存 25s），所以给独立短超时，
// 不让它拖死整轮枚举；地址固定不接受用户填写（防 SSRF，同 crt.sh/certspotter 口径）。
const sslboardDefaultURL = "https://sslboard.com/api/subdomains"

// sslboardBaseURL 是用例注入点，生产代码不改。
var sslboardBaseURL = sslboardDefaultURL

// sslboardTimeout 是 SSLBoard 的独立短超时——它慢，但不能拖垮整轮。
const sslboardTimeout = 8 * time.Second

type sslboardNode struct {
	Hostname      string         `json:"hostname"`
	HostnameCount int            `json:"hostname_count"`
	Children      []sslboardNode `json:"children"`
}

// fetchSSLBoardNames 查 SSLBoard 的 CT 子域名树，递归收集所有 hostname。
func fetchSSLBoardNames(ctx context.Context, opts SubdomainOptions, roots []string) ([]string, error) {
	if len(roots) == 0 {
		return nil, nil
	}
	base, err := url.Parse(sslboardBaseURL)
	if err != nil {
		return nil, err
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	clone := *client
	clone.Timeout = sslboardTimeout
	host := base.Host
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != host {
			return fmt.Errorf("SSLBoard 重定向到了其它主机，已中止")
		}
		if len(via) >= 3 {
			return fmt.Errorf("SSLBoard 重定向次数过多，已中止")
		}
		return nil
	}

	seen := map[string]bool{}
	out := make([]string, 0)
	var collect func(n sslboardNode)
	collect = func(n sslboardNode) {
		name := normalizeDomain(n.Hostname)
		if name != "" && !seen[name] && rootOfKnown(name, roots) != "" {
			seen[name] = true
			out = append(out, name)
		}
		for _, c := range n.Children {
			collect(c)
		}
	}

	for _, r := range roots {
		if ctx.Err() != nil {
			break
		}
		q := url.Values{}
		q.Set("domain", r)
		u := *base
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			continue
		}
		resp, err := clone.Do(req)
		if err != nil {
			continue // 单根失败不影响其它根（超时也静默跳过）
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, subPublicMaxBody))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var payload struct {
			Root sslboardNode `json:"root"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			continue // 格式不对当这一源没有，不假装成功
		}
		collect(payload.Root)
		if len(out) >= subPublicMaxNames {
			break
		}
	}
	if len(out) > subPublicMaxNames {
		out = out[:subPublicMaxNames]
	}
	// 过滤通配符
	filtered := out[:0]
	for _, n := range out {
		if !strings.HasPrefix(n, "*") {
			filtered = append(filtered, n)
		}
	}
	return filtered, nil
}
