// Package tmpstore 管理运行期临时文件的分区与回收。
//
// 为什么不能直接 os.MkdirTemp("", ...)：容器里的 /tmp 属于「运行时状态」——
// 重建容器即丢，运维也看不见它涨到多大；而这些目录（报告暂存、POC 同步、取证
// 截图）恰恰是排查问题时最想看的。统一放到 ${DATA_DIR}/tmp/<分区>/ 下，配一条
// 启动 TTL 兜底，异常退出留下的残片就不会无限堆积。
package tmpstore

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// 分区名。固定枚举，避免调用方随手拼字符串把回收规则漏掉。
const (
	KindWork    = "work"    // 报告渲染 / 导出 / 归档恢复的中间目录
	KindCaptcha = "captcha" // 验证码截图（功能已撤，仅回收存量）
	KindBuffer  = "buffer"  // 任务窗口流量缓冲
)

// Kinds 是全部受管分区。
var Kinds = []string{KindWork, KindCaptcha, KindBuffer}

// Base 返回数据目录下的 tmp 根。
func Base(dataDir string) string { return filepath.Join(dataDir, "tmp") }

// Prepare 建好全部分区目录。已存在则什么都不做。
func Prepare(dataDir string) error {
	for _, k := range Kinds {
		if err := os.MkdirAll(filepath.Join(Base(dataDir), k), 0o755); err != nil {
			return fmt.Errorf("tmpstore: 创建分区 %s: %w", k, err)
		}
	}
	return nil
}

// Make 在指定分区下建一个本次专用的临时目录（调用方负责在用完时删除）。
//
// pattern 里的 * 会被随机串替换，与 os.MkdirTemp 语义一致。
func Make(dataDir, kind, pattern string) (string, error) {
	dir := filepath.Join(Base(dataDir), kind)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("tmpstore: 创建分区 %s: %w", kind, err)
	}
	return os.MkdirTemp(dir, pattern)
}

// Sweep 清掉各分区里修改时间早于 ttl 的条目，返回删除数量。
//
// 只清「本进程之前留下的」：启动时执行一次，因此不会碰到正在使用的目录
// （正在用的目录刚刚被创建/写入，mtime 是新的）。单个条目删不掉只记数跳过，
// 不能让清理把启动搞挂。
func Sweep(dataDir string, ttl time.Duration) (int, error) {
	if ttl <= 0 {
		return 0, nil
	}
	cutoff := time.Now().Add(-ttl)
	removed := 0
	var firstErr error
	for _, k := range Kinds {
		dir := filepath.Join(Base(dataDir), k)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, e := range entries {
			info, ierr := e.Info()
			if ierr != nil || info.ModTime().After(cutoff) {
				continue
			}
			if rerr := os.RemoveAll(filepath.Join(dir, e.Name())); rerr != nil {
				continue
			}
			removed++
		}
	}
	return removed, firstErr
}
