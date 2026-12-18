// Command cvepoc 以独立进程方式跑 CVE 情报导入与 GitHub PoC 采集。
//
// 为什么单独做一个命令：采集要连续跑几小时甚至几天（二十年 NVD 年度 feed +
// 上千个目标 CVE 逐个搜公开 PoC），挂在 Web 服务里既占资源又不便于单独重启。
// 这个进程只连数据库，不监听端口，可与主服务并存。
//
//	./cvepoc -dsn 'postgres://jingwei:***@127.0.0.1:55432/jingwei?sslmode=disable' \
//	  -years 20 -batch 50 -loop
//
// 首次运行会导入最近 N 年的 NVD 年度 feed（按年份记在设置 cve_poc_year_done_<year> 里，
// 已成功的年份重启不会重导，失败的年份下次自动重试）；之后每轮按优先级给缺 PoC 的
// 目标 CVE 找公开 PoC，入库时同步写 poc_catalog（厂商/产品/漏洞类型/指纹），供指纹匹配选模板。
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Domren/jingwei/server"
)

func main() {
	dsn := flag.String("dsn", "", "PostgreSQL DSN（留空则读 JINGWEI_PG_DSN / 配置文件）")
	dir := flag.String("dir", "./data", "数据目录")
	years := flag.Int("years", 20, "首次导入的 NVD 年度 feed 年数（0 = 不导入）")
	batch := flag.Int("batch", 50, "每轮采集处理的目标 CVE 数")
	loop := flag.Bool("loop", true, "常驻循环（false = 跑完一轮就退出）")
	roundWait := flag.Duration("round-wait", 5*time.Minute, "两轮采集之间的间隔")
	incEvery := flag.Duration("incremental-every", 24*time.Hour, "NVD 增量导入间隔")
	flag.Parse()

	if *dsn != "" {
		if err := os.Setenv("JINGWEI_PG_DSN", *dsn); err != nil {
			log.Fatalf("设置 JINGWEI_PG_DSN 失败：%v", err)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("[cve-poc] 采集进程启动：years=%d batch=%d loop=%v round-wait=%s", *years, *batch, *loop, *roundWait)
	if err := server.RunCVEPoCCollector(ctx, server.CVEPoCCollectorOptions{
		Dir:              *dir,
		Years:            *years,
		Batch:            *batch,
		Loop:             *loop,
		RoundWait:        *roundWait,
		IncrementalEvery: *incEvery,
	}); err != nil && ctx.Err() == nil {
		log.Fatalf("[cve-poc] 采集进程退出：%v", err)
	}
	log.Printf("[cve-poc] 采集进程结束")
}
