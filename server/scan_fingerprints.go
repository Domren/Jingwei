package server

import (
	"crypto/md5"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Domren/jingwei/fingerprint"
	"github.com/Domren/jingwei/internal/httpc"
	"github.com/Domren/jingwei/scanner"
)

// collectFingerprints 在模板匹配前对已发现的服务做一次轻量识别：
// body / header / title + favicon 的 MMH3 + MD5（fofa 风格），命中写入 asset_fingerprints。
//
// 预算刻意收紧：最多 4 个服务、单请求 4 秒、响应体最多 256KB、favicon 最多 64KB。
// 指纹是"加速选择的信号"，不是第二个漏扫任务——不能在这里把时间烧光。
func (r *scanRun) collectFingerprints(services []scanner.WebService) ([]string, map[string]string) {
	versions := map[string]string{}
	if len(services) == 0 || r.pg == nil {
		return nil, versions
	}
	rules, err := r.pg.LoadFingerprintRules()
	if err != nil || len(rules) == 0 {
		r.logf("match", "指纹规则库不可用（%d 条）：%v，沿用服务自带技术栈", len(rules), err)
		return nil, versions
	}
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 2 {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	// 没有显式 Transport 时 Wrap(nil) 等价于 http.DefaultTransport，包一层后
	// 该 client 的请求同样经过统一出口（记录/审计都从这里走）。
	httpc.WrapClient(client)
	techSet := map[string]bool{}
	limit := 4
	if len(services) < limit {
		limit = len(services)
	}
	for i := 0; i < limit; i++ {
		svc := services[i]
		target := strings.TrimSpace(svc.URL)
		if target == "" {
			continue
		}
		in := fingerprint.Input{Title: svc.Title}
		resp, err := client.Get(target)
		if err != nil {
			continue
		}
		hdr := make([]string, 0, len(resp.Header))
		for k, vs := range resp.Header {
			hdr = append(hdr, k+": "+strings.Join(vs, ","))
		}
		in.Header = strings.Join(hdr, "\n")
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		in.Body = string(body)
		in.Status = strconv.Itoa(resp.StatusCode)
		if in.Title == "" {
			if m := titleRE.FindSubmatch(body); len(m) == 2 {
				in.Title = strings.TrimSpace(string(m[1]))
			}
		}
		if icon := fetchFavicon(client, target); len(icon) > 0 && isFaviconImage(icon) {
			in.IconMMH3 = fingerprint.Mmh3Hash32(icon)
			sum := md5.Sum(icon)
			in.IconMD5 = hex.EncodeToString(sum[:])
		}
		matchRules := make([]fingerprint.Rule, 0, len(rules))
		for _, r := range rules {
			matchRules = append(matchRules, fingerprint.Rule{
				ID: r.ID, Name: r.Name, Family: r.Family, Vendor: r.Vendor, Rule: r.Rule,
			})
		}
		obs := fingerprint.Match(matchRules, in)
		for _, o := range obs {
			product := strings.TrimSpace(o.Product)
			if product == "" {
				continue
			}
			techSet[strings.ToLower(product)] = true
			if o.Version != "" {
				versions[strings.ToLower(product)] = o.Version
			}
			if err := r.pg.SaveAssetFingerprint(0, target, product, o.Version, o.Family,
				o.Locations, o.Evidence, "hit"); err != nil {
				r.logf("match", "落指纹失败 %s: %v", product, err)
			}
		}
		if len(obs) > 0 {
			r.logf("match", "%s 指纹命中 %d 条：%s", target, len(obs), strings.Join(productNames(obs), ", "))
		}
	}
	techs := make([]string, 0, len(techSet))
	for t := range techSet {
		techs = append(techs, t)
	}
	return techs, versions
}

var titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title\s*>`)

func productNames(obs []fingerprint.Observation) []string {
	out := make([]string, 0, len(obs))
	for _, o := range obs {
		if o.Version != "" {
			out = append(out, o.Product+" "+o.Version)
		} else {
			out = append(out, o.Product)
		}
	}
	return out
}

func fetchFavicon(client *http.Client, target string) []byte {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	// 先看页面里的 <link rel="icon">，没有就用站点根 /favicon.ico。
	iconURL := strings.TrimSuffix(u.Scheme+"://"+u.Host, "/") + "/favicon.ico"
	resp, err := client.Get(iconURL)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return b
}

func isFaviconImage(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	return (b[0] == 0x89 && string(b[1:4]) == "PNG") ||
		(b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff) ||
		string(b[:6]) == "GIF87a" || string(b[:6]) == "GIF89a" || string(b[:2]) == "BM"
}

func (r *scanRun) fingerprintVersionRanges() (map[int64][2]string, error) {
	if r.pg == nil {
		return nil, nil
	}
	return r.pg.POCVersionRanges()
}
