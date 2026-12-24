package server

import (
	"strings"
	"sync"
	"time"

	"github.com/Domren/jingwei/scanner"
)

// 测试注入点：阶段 4/6 会打真实 DNS 与 AXFR，用例里换成受控编排，避免单测打外网。
var (
	reconResolveCandidateNames = func(r *scanRun, names []string, timeout time.Duration) []string {
		return r.resolveCandidateNames(names, timeout)
	}
	reconTryZoneTransfer = scanner.TryZoneTransfer
)

// recon 资产测绘的子域名阶段（2026-12-17，按业界流水线重构）。
//
// 顺序（对齐 reconftw / 业界 deep-dive）：
//  1. CT 被动收集（crt.sh，默认开——用户 2026-12-17 拍板）：种子名字，最准
//  2. 字典爆破（内置 Tier-1 高频词 959 条）：补被动拿不到的
//  3. DNS 解析验证（枚举引擎自带 A/AAAA/CNAME + 泛解析检测）：确认存活
//  4. 排列组合（dnsgen 思想 Go 实现）：对已发现名字派生变体再解析
//  5. 递归（可选，默认 1 层）：对发现的子域名作为新根再枚举
//  6. AXFR（可选尝试）：对每个根试 zone transfer，成功则整 zone 拿下
//
// 全部复用现有预算闸门与范围闸；CT 是唯一把根域名发往第三方的一步，
// 默认开（用户拍板），但保留开关以便敏感目标关闭。
func (r *scanRun) reconSubdomains(targets []scanner.Target, summary map[string]any, logf func(format string, args ...any)) []scanner.Target {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// 原始目标字符串（Host/URL）→ 根域名
	raws := make([]string, 0, len(targets))
	seen := map[string]bool{}
	for _, t := range targets {
		h := strings.TrimSpace(t.Host)
		if h == "" {
			h = strings.TrimSpace(t.Raw)
		}
		if h != "" && !seen[strings.ToLower(h)] {
			seen[strings.ToLower(h)] = true
			raws = append(raws, h)
		}
	}
	roots, err := scanner.SubdomainRootsFromTargets(raws)
	if err != nil || len(roots) == 0 {
		return nil // 纯 IP/CIDR 无子域名，静默跳过
	}

	// ---- 阶段 1+2+3：CT（默认开）+ 字典 + DNS 解析验证，一次枚举搞定 ----
	opts := scanner.SubdomainOptions{
		Words:       scanner.SubdomainWordlist,
		Concurrency: 16,
		Timeout:     3 * time.Second,
		MaxQueries:  20000,
		MaxNames:    5000,
		Sources:     []string{"crtsh", "certspotter", "sslboard"}, // 默认开 CT，三级容错（2026-12-17）
		Resolver:    scanner.NewSystemSubdomainResolver(3 * time.Second),
		Logf:        logf,
	}
	outcome, err := subdomainEnumerate(r.ctx, roots, opts)
	if err != nil || r.ctx.Err() != nil {
		logf("子域名枚举失败或中断：%v", err)
		return nil
	}
	summary["subdomains_roots"] = len(roots)
	summary["subdomains_ct_on"] = outcome.PublicOn
	summary["subdomains_ct_names"] = outcome.PublicNames
	summary["subdomains_found"] = len(outcome.Found)
	summary["subdomains_queries"] = outcome.Queried
	summary["subdomains_stopped"] = outcome.Stopped
	// 覆盖面的不完整项不能丢：泛解析剔除、未判定次数、公开接口失败/跳过也要进 summary。
	summary["subdomains_wildcard_roots"] = outcome.WildcardRoots
	summary["subdomains_wildcard_dropped"] = outcome.WildcardDropped
	summary["subdomains_unresolved"] = outcome.Unresolved
	summary["subdomains_public_errors"] = outcome.PublicErrors
	summary["subdomains_public_skipped"] = outcome.PublicSkipped
	summary["subdomains_text"] = outcome.SubdomainText()
	logf("阶段1-3 CT+字典+DNS解析：%d 根域，CT 命中 %d，总命中 %d，查询 %d（%s）",
		len(roots), outcome.PublicNames, len(outcome.Found), outcome.Queried, outcome.SubdomainText())

	allNames := make(map[string]bool)
	for _, t := range targets {
		allNames[strings.ToLower(strings.TrimSpace(t.Host))] = true
	}
	for _, f := range outcome.Found {
		allNames[strings.ToLower(strings.TrimSpace(f.Name))] = true
	}

	// ---- 阶段 4：排列组合（dnsgen 思想）----
	known := make([]string, 0, len(outcome.Found))
	for _, f := range outcome.Found {
		known = append(known, f.Name)
	}
	perm := scanner.PermuteSubdomains(known, roots, 3000)
	permResolved := reconResolveCandidateNames(r, perm, 3*time.Second)
	summary["subdomains_permutations"] = len(perm)
	summary["subdomains_permutation_hits"] = len(permResolved)
	logf("阶段4 排列组合：派生 %d 个变体，解析命中 %d", len(perm), len(permResolved))
	for _, n := range permResolved {
		allNames[strings.ToLower(n)] = true
	}

	// ---- 阶段 5：递归（对发现的一级子域名作为新根再枚举，默认 1 层）----
	recursiveRoots := pickRecursiveRoots(known, roots, 8)
	if len(recursiveRoots) > 0 {
		recOpts := opts
		if len(recOpts.Words) > 500 {
			recOpts.Words = recOpts.Words[:500]
		}
		recOpts.MaxQueries = 3000
		recOpts.Sources = nil // 递归不再碰 CT，避免重复请求第三方
		recOut, rerr := subdomainEnumerate(r.ctx, recursiveRoots, recOpts)
		if rerr == nil {
			summary["subdomains_recursive_roots"] = len(recursiveRoots)
			summary["subdomains_recursive_hits"] = len(recOut.Found)
			logf("阶段5 递归：%d 个二级根，命中 %d", len(recursiveRoots), len(recOut.Found))
			for _, f := range recOut.Found {
				allNames[strings.ToLower(strings.TrimSpace(f.Name))] = true
			}
		}
	}

	// ---- 阶段 6：AXFR（可选尝试，失败静默）----
	for _, root := range roots {
		if r.ctx.Err() != nil {
			break
		}
		axfrNames, aerr := reconTryZoneTransfer(r.ctx, root, 5*time.Second)
		if aerr == nil && len(axfrNames) > 0 {
			summary["subdomains_axfr_root"] = root
			summary["subdomains_axfr_hits"] = len(axfrNames)
			logf("阶段6 AXFR：%s 区域传送成功，拿到 %d 个名字", root, len(axfrNames))
			for _, n := range axfrNames {
				allNames[strings.ToLower(n)] = true
			}
			break
		}
	}

	// 汇总：把全部名字（去掉原始目标与根域）转成 Target 交给 Discover
	extraRaw := make([]string, 0, len(allNames))
	for name := range allNames {
		if name == "" || seen[name] {
			continue
		}
		isRoot := false
		for _, rt := range roots {
			if name == rt {
				isRoot = true
				break
			}
		}
		if !isRoot {
			extraRaw = append(extraRaw, name)
		}
	}
	summary["subdomains_added"] = len(extraRaw)
	extra, err := scanner.ParseTargets(extraRaw)
	if err != nil {
		logf("子域名目标解析失败：%v", err)
		return nil
	}
	logf("子域名测绘完成：新增 %d 个目标并入资产发现", len(extra))
	return extra
}

// resolveCandidateNames 用现有解析器验证排列组合产物，只保留能解析的（NXDOMAIN 丢弃）。
// 用 WaitGroup + 有缓冲 results（固定 len(names)，每个 goroutine 最多写一次），
// 主 goroutine 只在 wg.Wait 之后 close —— 不与 worker 竞争任何信号，杜绝死锁。
func (r *scanRun) resolveCandidateNames(names []string, timeout time.Duration) []string {
	if len(names) == 0 {
		return nil
	}
	resolver := scanner.NewSystemSubdomainResolver(timeout)
	results := make(chan string, len(names))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, name := range names {
		if r.ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-r.ctx.Done():
			continue // 修复：break 只跳出 select，会启动没拿到令牌却释放令牌的 goroutine
		}
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			defer func() { <-sem }()
			recs, err := resolver.Resolve(r.ctx, n)
			if err == nil && len(recs) > 0 {
				results <- n
			}
		}(name)
	}
	wg.Wait()
	close(results)
	out := make([]string, 0, len(results))
	for n := range results {
		out = append(out, n)
	}
	return out
}

// pickRecursiveRoots 挑适合再递归的一级子域名（排除 www/mail 等叶子），最多 limit 个。
func pickRecursiveRoots(known []string, roots []string, limit int) []string {
	rootSet := map[string]bool{}
	for _, rt := range roots {
		rootSet[strings.ToLower(rt)] = true
	}
	skip := map[string]bool{"www": true, "mail": true, "ftp": true, "ns1": true, "ns2": true}
	var out []string
	seen := map[string]bool{}
	for _, raw := range known {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if seen[name] {
			continue
		}
		for rt := range rootSet {
			if strings.HasSuffix(name, "."+rt) {
				label := strings.TrimSuffix(strings.TrimSuffix(name, rt), ".")
				if label != "" && !strings.Contains(label, ".") && !skip[label] {
					seen[name] = true
					out = append(out, name)
				}
				break
			}
		}
		if len(out) >= limit {
			break
		}
	}
	return out
}
