package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// certspotter 证书透明度源（2026-12-17）。
//
// 背景：crt.sh 单点依赖不可靠（实测对本出口 nginx 502，连首页都挂），
// 需要备用 CT 源。certspotter 是公开 CT API，返回 [{"dns_names":[...]}]，
// 同样不接触目标、只查公开证书日志。与 crt.sh 一样是「根域名外发第三方」，
// 受同一授权口径约束（recon 默认开 CT 时两者都发；敏感目标可关）。
//
// 地址固定不接受用户填写，避免枚举接口变成 SSRF 跳板。
const certspotterDefaultURL = "https://api.certspotter.com/v1/issuances"

// certspotterBaseURL 是用例注入点，生产代码不改。
var certspotterBaseURL = certspotterDefaultURL

type certspotterEntry struct {
	DNSNames []string `json:"dns_names"`
}

// fetchCertspotterNames 向 certspotter 查根域名的证书透明度记录，返回范围内的名字。
func fetchCertspotterNames(ctx context.Context, opts SubdomainOptions, roots []string) ([]string, error) {
	if len(roots) == 0 {
		return nil, nil
	}
	base, err := url.Parse(certspotterBaseURL)
	if err != nil {
		return nil, err
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: subPublicTimeout}
	}
	clone := *client
	clone.Timeout = subPublicTimeout
	// 重定向只认同一 host，与 crt.sh 同口径，杜绝 SSRF。
	host := base.Host
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != host {
			return fmt.Errorf("certspotter 重定向到了其它主机，已中止")
		}
		if len(via) >= 3 {
			return fmt.Errorf("certspotter 重定向次数过多，已中止")
		}
		return nil
	}

	seen := map[string]bool{}
	out := make([]string, 0)
	for _, r := range roots {
		if ctx.Err() != nil {
			break
		}
		q := url.Values{}
		q.Set("domain", r)
		q.Set("include_subdomains", "true")
		q.Set("expand", "dns_names")
		u := *base
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			continue
		}
		resp, err := clone.Do(req)
		if err != nil {
			continue // 单根失败不影响其它根
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, subPublicMaxBody))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var entries []certspotterEntry
		if err := json.Unmarshal(body, &entries); err != nil {
			continue // 响应格式不对就当这一源没有，不假装成功
		}
		for _, e := range entries {
			for _, raw := range e.DNSNames {
				name := normalizeDomain(raw)
				if name == "" || seen[name] {
					continue
				}
				if rootOfKnown(name, roots) == "" {
					continue // 不是本次授权根下的名字，丢掉
				}
				seen[name] = true
				out = append(out, name)
			}
		}
		if len(out) >= subPublicMaxNames {
			break
		}
	}
	if len(out) > subPublicMaxNames {
		out = out[:subPublicMaxNames]
	}
	// 过滤掉通配符条目（certspotter 偶尔返回 *.domain）
	filtered := out[:0]
	for _, n := range out {
		if !strings.HasPrefix(n, "*") {
			filtered = append(filtered, n)
		}
	}
	return filtered, nil
}
