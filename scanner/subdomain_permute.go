package scanner

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// 排列组合（dnsgen / altdns 思想的 Go 原生实现，2026-12-17）。
//
// 输入：已确认存在的子域名（如 sso.example.com、api.example.com）。
// 输出：基于这些名字派生的候选变体（sso-test / test-sso / sso.test / sso2 / api-dev …）。
// 纯字符串变换，不发任何网络请求——解析交给调用方统一做，与字典爆破同一条 DNS 验证路径。
//
// 派生规则（对齐 dnsgen 核心 permutator + 文章第五点的例子）：
//  1. 前后缀：给第一段加 -/+ . +高信号词（dev/test/prod/old/new/api/admin/vpn 等）
//  2. 点号拆分：sso.test（把两段词用点连接，文章 sso.huoxian.cn 的例子）
//  3. 数字变换：api2 → api1/api3/api01（已有数字 ±1 与补零）
//  4. 云/微服务模式：加 -aws/-azure/-service/-internal 等后缀
//
// 输入名字的第一段会被拆成「词干 + 结尾数字」两部分，词干用于所有组合。
var permuteAffixes = []string{
	"test", "dev", "prod", "staging", "stage", "pre", "uat", "qa", "beta", "demo",
	"old", "new", "bak", "backup", "temp", "tmp", "int", "internal", "intranet",
	"admin", "manage", "api", "web", "www", "mobile", "vpn", "ci", "devops",
	"aws", "azure", "gcp", "service", "svc", "cluster", "node",
}

// 一段名字里的结尾数字，如 api2 → (api, 2)。
var trailingNumRE = regexp.MustCompile(`^(.+?)(\d{1,3})$`)

// PermuteSubdomains 对已发现子域名生成排列组合候选。
// known 是已确认存在的完整子域名（可含根域），roots 用于判断哪些是根域下的名字。
// maxOut 限制总输出条数（0=不限），防止组合爆炸。
func PermuteSubdomains(known []string, roots []string, maxOut int) []string {
	rootSet := map[string]bool{}
	for _, r := range roots {
		rootSet[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), "."))] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0)
	add := func(name string) {
		if maxOut > 0 && len(out) >= maxOut {
			return // 已满，后续候选不再入列
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}

	// 从每个已知名字里取出「标签前缀」和「根域」。
	type parts struct{ label, root string }
	var names []parts
	for _, raw := range known {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if name == "" {
			continue
		}
		add(name) // 原始名字也保留，方便调用方去重
		matchedRoot := ""
		for r := range rootSet {
			if name == r || strings.HasSuffix(name, "."+r) {
				if len(r) > len(matchedRoot) {
					matchedRoot = r
				}
			}
		}
		if matchedRoot == "" || name == matchedRoot {
			continue
		}
		label := strings.TrimSuffix(strings.TrimSuffix(name, matchedRoot), ".")
		if label == "" || strings.Contains(label, ".") {
			continue // 只处理一级标签；多级的交给递归阶段
		}
		names = append(names, parts{label: label, root: matchedRoot})
	}

	for _, p := range names {
		stem, num := splitTrailingNum(p.label)
		// 规则1：前后缀
		for _, afx := range permuteAffixes {
			add(stem + "-" + afx + "." + p.root)
			add(afx + "-" + stem + "." + p.root)
			add(stem + afx + "." + p.root)
			// 规则2：点号拆分（sso.test.example.com）
			add(stem + "." + afx + "." + p.root)
		}
		// 规则3：数字变换
		if num >= 0 {
			for _, n := range []int{num - 1, num + 1} {
				if n >= 0 && n <= 999 {
					add(stem + strconv.Itoa(n) + "." + p.root)
				}
			}
			if num < 10 {
				add(stem + "0" + strconv.Itoa(num) + "." + p.root)
			}
		}
	}
	sort.Strings(out)
	if maxOut > 0 && len(out) > maxOut {
		out = out[:maxOut]
	}
	return out
}

func splitTrailingNum(label string) (string, int) {
	m := trailingNumRE.FindStringSubmatch(label)
	if m == nil {
		return label, -1
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return label, -1
	}
	return m[1], n
}
