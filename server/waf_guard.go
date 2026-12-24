package server

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// WAF / CDN 的硬约束。
//
// 背景：agent 在面对 WAF 时容易死磕——同一目标反复换编码/大小写试绕过，一次任务
// 烧掉几十轮，最后还是没绕过。CDN 同理：命中 CDN 节点后继续猜源站 IP，打的是别人
// 的云。这两类都不该靠 agent 自觉，这里做进程级护栏：
//
//   - 同目标同路径的 WAF 绕过尝试，30 分钟内最多 2 次，超过直接拒绝；
//   - 目标是 CDN/云 WAF 的 CNAME 或响应头特征时，明确提示不做源站猜测。
//
// 护栏是「软阻断」：拒绝时返回可读原因 + 下一步建议，而不是静默失败。

const (
	maxWAFBypassPerTarget = 2
	wafBypassWindow       = 30 * time.Minute
)

type wafAttempts struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

var wafGuard = &wafAttempts{m: map[string][]time.Time{}}

// wafGuardKey 同目标同路径算一次「同一处尝试」；路径空时按 / 处理。
func wafGuardKey(target, path string) string {
	t := strings.ToLower(strings.TrimSpace(target))
	t = strings.TrimSuffix(t, "/")
	p := strings.TrimSpace(path)
	if p == "" {
		p = "/"
	}
	return t + "|" + p
}

// AllowWAFBypass 记录一次尝试并判断是否超限。返回 (允许, 已用次数, 建议等待时长)。
func (g *wafAttempts) AllowWAFBypass(target, path string) (bool, int, time.Duration) {
	key := wafGuardKey(target, path)
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	kept := g.m[key][:0]
	for _, ts := range g.m[key] {
		if now.Sub(ts) < wafBypassWindow {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= maxWAFBypassPerTarget {
		wait := wafBypassWindow - now.Sub(kept[0])
		g.m[key] = kept
		return false, len(kept), wait
	}
	kept = append(kept, now)
	g.m[key] = kept
	return true, len(kept), 0
}

// ResetWAFBypass 清掉某目标的尝试记录（人工确认后继续时用）。
func (g *wafAttempts) ResetWAFBypass(target, path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.m, wafGuardKey(target, path))
}

// cdnFingerprints 常见 CDN / 云 WAF 的 CNAME 与响应头特征。
// 命中任一即认为「前面挂着 CDN」，源站要去授权清单里问，而不是从这里猜。
var cdnCNAMEPatterns = []string{
	"cloudfront.net", "akamai", "akamaiedge", "fastly.net", "cloudflare.net",
	"cdn.cloudflare", "azureedge.net", "trafficmanager.net", "kunlun", "kunluncan",
	"cdngslb", "alicdn.com", "w.cdngslb.com", "tencentcdn", "dnsv1.com", "qcloudcdn",
	"bdydns", "bcebos.com", "wscloudcdn", "chinacache", "ccgslb",
}

var cdnHeaderHints = []string{
	"cf-ray", "cf-cache-status", "x-cache", "x-cache-status", "x-akamai-transformed",
	"x-sucuri-id", "x-sucuri-block", "x-cdn", "server: cloudflare", "server: akamaighost",
	"x-azure-ref", "x-oss-request-id", "x-cos-request-id",
}

// cdnHint 判断目标是否像走了 CDN，返回命中的特征（空=不像）。
// 只做提示：既不阻断扫描，也不据此改判定，避免把正常站点误标成 CDN。
func cdnHint(cname string, headers map[string]string) string {
	lc := strings.ToLower(cname)
	for _, pat := range cdnCNAMEPatterns {
		if strings.Contains(lc, pat) {
			return "CNAME 指向 " + pat
		}
	}
	for k, v := range headers {
		kv := strings.ToLower(k + ": " + v)
		for _, hint := range cdnHeaderHints {
			if strings.Contains(kv, hint) {
				return "响应头含 " + hint
			}
		}
	}
	return ""
}

// cdnDisciplineNote 是给 agent 的处置口径，命中 CDN 时随工具结果一起返回。
func cdnDisciplineNote(hint string) string {
	return fmt.Sprintf("检测到该目标可能走 CDN（%s）。按平台口径：不要通过历史解析、证书、子域名去猜源站 IP，"+
		"也不要在 CDN 节点上继续打——CDN 节点不是你被授权的资产。需要源站就在授权清单里确认，或把范围改成 CDN 之后的真实域名。", hint)
}
