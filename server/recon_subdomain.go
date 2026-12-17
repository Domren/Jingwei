package server

import (
	"strings"
	"time"

	"github.com/Domren/jingwei/scanner"
)

// P2 2026-12-17: 资产测绘旁路里的「子域名测绘」。
//
// 用户口径：端口/资产测绘要覆盖全，且要能单独做。子域名是资产测绘的一部分，
// recon 模式必须包含它——不只是扫描已给的 IP/域名。做法：对目标里的域名做
// 一轮子域名枚举（内置字典），把发现的子域名作为额外目标并入后续 Discover，
// 于是端口扫描、服务指纹、HTTP(S) 探测、应用发现、资产入库与任务关联会统一
// 覆盖到这些子域。
//
// 与独立子域名任务的关系：这里只借枚举引擎拿名字，不写 subdomain_tasks 台账，
// 也不重复做端口探测（交给 Discover 统一做），避免与独立子域名线冲突。
//
// logf 由调用方传入（execute 传 r.logf），单测可传 noop——不依赖 scanRun 状态。
func (r *scanRun) reconSubdomains(targets []scanner.Target, summary map[string]any, logf func(format string, args ...any)) []scanner.Target {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	// 用目标的 Host 作根域名输入（SubdomainRootsFromTargets 接受裸域名字符串）。
	raws := make([]string, 0, len(targets))
	seen := map[string]bool{}
	for _, t := range targets {
		h := strings.TrimSpace(t.Host)
		if h == "" {
			h = strings.TrimSpace(t.Raw)
		}
		if h != "" && !seen[h] {
			seen[h] = true
			raws = append(raws, h)
		}
	}
	roots, err := scanner.SubdomainRootsFromTargets(raws)
	if err != nil || len(roots) == 0 {
		return nil // 纯 IP/CIDR 目标没有子域名，静默跳过
	}
	opts := scanner.SubdomainOptions{
		Words:       scanner.SubdomainWordlist,
		Concurrency: 16,
		Timeout:     3 * time.Second,
		MaxQueries:  20000,
		Sources:     nil, // recon 默认不碰第三方；需要 crt.sh 时用独立子域名任务
		Resolver:    scanner.NewSystemSubdomainResolver(3 * time.Second),
		Logf:        logf,
	}
	outcome, err := subdomainEnumerate(r.ctx, roots, opts)
	if err != nil || r.ctx.Err() != nil {
		logf("子域名测绘失败或中断：%v", err)
		return nil
	}
	extraRaw := make([]string, 0, len(outcome.Found))
	for _, t := range targets {
		seen[strings.ToLower(strings.TrimSpace(t.Host))] = true
	}
	for _, f := range outcome.Found {
		name := strings.TrimSpace(f.Name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		extraRaw = append(extraRaw, name)
	}
	summary["subdomains_found"] = len(outcome.Found)
	summary["subdomains_added"] = len(extraRaw)
	summary["subdomains_roots"] = len(roots)
	summary["subdomains_queries"] = outcome.Queried
	summary["subdomains_stopped"] = outcome.Stopped
	logf("子域名测绘：%d 个根域，命中 %d 个名字，新增 %d 个目标（已并入资产发现）",
		len(roots), len(outcome.Found), len(extraRaw))
	if len(extraRaw) == 0 {
		return nil
	}
	extra, err := scanner.ParseTargets(extraRaw)
	if err != nil {
		logf("新增子域名目标解析失败：%v", err)
		return nil
	}
	return extra
}
