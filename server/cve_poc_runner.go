package server

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"
)

// 独立采集进程：不需要 Web 服务常驻，直接连库跑「NVD 情报 + GitHub PoC 采集」。
// 云端用它慢慢把二十年高危低难度 CVE 的 PoC 补齐，不占用也不重启主服务。

// settingCVEPoCYearDonePrefix 按年份记录年度 feed 是否已成功导入。
// 之前只有一个总开关：某一年的 feed 下载失败也会被记成「全部完成」，
// 结果缺的那几年永远补不回来（实测 2024 及更早几乎为空）。改成按年记账，
// 失败的那年下次启动会重试，已成功的年份不再重下。
const settingCVEPoCYearDonePrefix = "cve_poc_year_done_"

// CVEPoCCollectorOptions 是独立采集进程的运行参数。
type CVEPoCCollectorOptions struct {
	Dir              string        // 数据目录（仅用于 Manager 初始化）
	Years            int           // 首次导入的 NVD 年度 feed 年数；0 = 不导
	Batch            int           // 每轮采集处理多少个目标 CVE
	Loop             bool          // 是否常驻循环
	RoundWait        time.Duration // 两轮采集之间的间隔
	IncrementalEvery time.Duration // NVD 增量导入间隔
}

// RunCVEPoCCollector 跑采集直到 ctx 取消。数据库连接走 JINGWEI_PG_DSN（或配置文件）。
func RunCVEPoCCollector(ctx context.Context, opts CVEPoCCollectorOptions) error {
	if strings.TrimSpace(opts.Dir) == "" {
		opts.Dir = "./data"
	}
	if opts.Batch <= 0 {
		opts.Batch = cvePocDefaultPerRun
	}
	if opts.RoundWait <= 0 {
		opts.RoundWait = 5 * time.Minute
	}
	if opts.IncrementalEvery <= 0 {
		opts.IncrementalEvery = 24 * time.Hour
	}
	m, err := NewManager(opts.Dir, "")
	if err != nil {
		return err
	}
	defer m.Close()
	s := &Server{m: m, ctx: ctx, cvePoc: &cvePocState{}}

	// 1) 二十年年度 feed：按年份记账，成功的年份不再重下，失败的年份下次重试。
	if opts.Years > 0 {
		s.importMissingNVDYears(ctx, opts.Years)
	}

	// 2) 采集循环：每轮按优先级补一批目标 CVE 的 PoC，中间按间隔歇着，
	//    避免把 GitHub 搜索限流打爆、也避免和渗透任务抢资源。
	lastIncremental := time.Time{}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if lastIncremental.IsZero() || time.Since(lastIncremental) >= opts.IncrementalEvery {
			s.cvePocRun(ctx, "incremental", 0, 0)
			lastIncremental = time.Now()
		}
		s.cvePocRun(ctx, "harvest", 0, opts.Batch)
		if !opts.Loop {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(opts.RoundWait):
		}
	}
}

// importMissingNVDYears 把最近 years 年里还没成功导入的年度 feed 补齐。
// 每年单独记账：只有「没报错且确实抓到条目」才算完成，避免失败年份被永久跳过。
func (s *Server) importMissingNVDYears(ctx context.Context, years int) {
	cfg := s.cvePocSettings()
	nowYear := time.Now().Year()
	for y := nowYear; y > nowYear-years; y-- {
		if err := ctx.Err(); err != nil {
			return
		}
		key := settingCVEPoCYearDonePrefix + strconv.Itoa(y)
		if v, ok, _ := s.m.pg.GetSetting(key); ok && strings.TrimSpace(v) != "" {
			continue
		}
		log.Printf("[cve-poc] 导入 NVD 年度 feed %d", y)
		fetched, created, updated, skipped, err := s.cvePocImportFeed(ctx, y, cfg)
		log.Printf("[cve-poc] NVD %d：抓取 %d，新增 %d，更新 %d，跳过 %d，err=%v",
			y, fetched, created, updated, skipped, err)
		if err != nil || fetched == 0 {
			log.Printf("[cve-poc] NVD %d 未完成，下次启动重试", y)
			continue
		}
		if err := s.m.pg.SetSetting(key, time.Now().Format(time.RFC3339)); err != nil {
			log.Printf("[cve-poc] 记录 NVD %d 完成状态失败：%v", y, err)
		}
	}
}
