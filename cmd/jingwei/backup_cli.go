package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Domren/jingwei/backup"
	"github.com/Domren/jingwei/config"
)

// runBackupCommand 实现 `jingwei backup`：容器内手动或定时备份。
//
// 为什么要做成子命令而不是只靠宿主机 cron：cron 配在宿主机上，换机器/重建环境
// 时它会静默消失，而备份消失是不会有人发现的。子命令可以直接由容器内的定时器
// 或外部编排调用，跟着镜像走。
//
// 输出 JSON，便于定时任务与脚本判定退出状态。
func runBackupCommand(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keep := fs.Int("keep", backup.DefaultKeep, "保留最近 N 份备份")
	dsn := fs.String("dsn", os.Getenv("JINGWEI_PG_DSN"), "数据库 DSN（默认读 JINGWEI_PG_DSN）")
	dataDir := fs.String("data", filepath.Join(config.BaseDir(), "data"), "数据目录（必须是绝对路径）")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "backup 参数错误: %v\n", err)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	res, err := backup.Run(ctx, backup.Options{DSN: *dsn, DataDir: *dataDir, Keep: *keep})
	out := map[string]any{
		"ok":      err == nil,
		"file":    res.File,
		"size":    res.Size,
		"total":   res.Total,
		"removed": res.Removed,
	}
	if err != nil {
		out["error"] = err.Error()
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	if err != nil {
		return 1
	}
	return 0
}
