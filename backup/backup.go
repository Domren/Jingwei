// Package backup 提供数据库逻辑备份：pg_dump -Fc 到数据目录，并轮转保留最近 N 份。
//
// 为什么必须有它：仓库里此前没有任何备份脚本，`docker compose down -v` 或一次误删
// 就等于全部丢失。备份产物只允许落在 jingwei 目录内（负责人 2026-12-08 定），
// 所以默认写 ${JINGWEI_DATA_DIR}/backups/pg/ —— data 是 bind mount，容器重建不影响。
//
// 同盘备份的边界必须说清：它只防误删、逻辑损坏与升级回滚，不防磁盘损坏、
// 不防整个 jingwei 目录被删。介质冗余与异地副本不属于平台职责。
package backup

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultKeep 是默认保留份数（每日一份 ≈ 一周）。
const DefaultKeep = 7

// minDumpSize 是 dump 的最小合理字节数。低于此值基本可判定 pg_dump 失败或空库，
// 避免把半截文件当成有效备份留在目录里冒充"有备份"。
const minDumpSize = 1024

// Options 是一次备份的输入。
type Options struct {
	DSN     string // postgres://user:pass@host:port/db?sslmode=...
	DataDir string // 宿主机数据目录（必须是绝对路径）
	Keep    int    // 保留份数，<=0 时用 DefaultKeep
}

// Result 是一次备份的结果，供调用方打印或回写接口。
type Result struct {
	File    string   // 新备份的绝对路径
	Size    int64    // 字节数
	Total   int      // 轮转后目录内剩余份数
	Removed []string // 本次删掉的旧备份
}

// conn 是从 DSN 拆出来的连接参数。拆开是为了把密码放进 PGPASSWORD 环境变量，
// 而不是写进命令行参数——后者会出现在进程列表（ps）里。
type conn struct {
	Host string
	Port string
	User string
	Pass string
	DB   string
}

func parseDSN(dsn string) (conn, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return conn{}, errors.New("数据库 DSN 为空：请设置 JINGWEI_PG_DSN")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return conn{}, fmt.Errorf("解析 DSN 失败: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return conn{}, fmt.Errorf("不支持的 DSN 协议 %q（只支持 postgres/postgresql）", u.Scheme)
	}
	c := conn{Host: u.Hostname(), Port: u.Port(), DB: strings.TrimPrefix(u.Path, "/")}
	if u.User != nil {
		c.User = u.User.Username()
		c.Pass, _ = u.User.Password()
	}
	if c.Host == "" || c.DB == "" {
		return conn{}, errors.New("DSN 缺少主机或数据库名")
	}
	if c.Port == "" {
		c.Port = "5432"
	}
	return c, nil
}

// Run 执行一次备份：pg_dump → 验头 → 改名 → 轮转。
//
// 写序刻意是「先写 .part 再 rename」：中途失败或被杀掉时，目录里不会出现一个
// 看起来有效、实际半截的 dump。校验不通过同样不 rename。
func Run(ctx context.Context, o Options) (Result, error) {
	keep := o.Keep
	if keep <= 0 {
		keep = DefaultKeep
	}
	dataDir := strings.TrimSpace(o.DataDir)
	if dataDir == "" {
		return Result{}, errors.New("数据目录为空")
	}
	if !filepath.IsAbs(dataDir) {
		return Result{}, fmt.Errorf("数据目录必须是绝对路径：%s", dataDir)
	}
	if st, err := os.Stat(dataDir); err != nil || !st.IsDir() {
		return Result{}, fmt.Errorf("数据目录不存在：%s", dataDir)
	}

	c, err := parseDSN(o.DSN)
	if err != nil {
		return Result{}, err
	}
	pgDump, err := exec.LookPath("pg_dump")
	if err != nil {
		return Result{}, errors.New("找不到 pg_dump：镜像需安装 postgresql-client（Dockerfile 已包含）；宿主机可用 deploy/backup.sh")
	}

	outDir := filepath.Join(dataDir, "backups", "pg")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("创建备份目录失败: %w", err)
	}

	file := filepath.Join(outDir, timeStampedName())
	tmp := file + ".part"
	defer os.Remove(tmp) // 成功时 rename 已移走，这里只会清理失败残留

	args := []string{"-Fc", "-h", c.Host, "-p", c.Port, "-d", c.DB, "-f", tmp}
	if c.User != "" {
		args = append(args, "-U", c.User)
	}
	cmd := exec.CommandContext(ctx, pgDump, args...)
	cmd.Env = append(os.Environ(), "PGPASSWORD="+c.Pass)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return Result{}, fmt.Errorf("pg_dump 失败: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	st, err := os.Stat(tmp)
	if err != nil {
		return Result{}, fmt.Errorf("备份文件未生成: %w", err)
	}
	if st.Size() < minDumpSize {
		return Result{}, fmt.Errorf("dump 过小（%dB），判定失败", st.Size())
	}
	if err := checkHeader(tmp); err != nil {
		return Result{}, err
	}
	if err := os.Rename(tmp, file); err != nil {
		return Result{}, fmt.Errorf("重命名备份失败: %w", err)
	}

	removed, total, err := rotate(outDir, keep)
	if err != nil {
		// 轮转失败不影响本次备份的有效性，但要如实告知。
		return Result{File: file, Size: st.Size(), Total: total}, fmt.Errorf("备份已生成但轮转失败: %w", err)
	}
	return Result{File: file, Size: st.Size(), Total: total, Removed: removed}, nil
}

// checkHeader 校验 pg_dump custom 格式的文件头（"PGDMP"）。
// 只看大小不够：被 SIGKILL 截断的文件也可能超过 1KB。
func checkHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 5)
	n, _ := f.Read(buf)
	if n < 5 || string(buf) != "PGDMP" {
		return errors.New("备份文件头不是 PGDMP，判定失败")
	}
	return nil
}

// rotate 按修改时间从新到旧保留 keep 份，返回被删除的文件与剩余份数。
func rotate(dir string, keep int) ([]string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}
	type item struct {
		path string
		mod  int64
	}
	var list []item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".dump") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, err := e.Info()
		if err != nil {
			continue
		}
		list = append(list, item{p, info.ModTime().UnixNano()})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].mod > list[j].mod })
	var removed []string
	for i := keep; i < len(list); i++ {
		if err := os.Remove(list[i].path); err == nil {
			removed = append(removed, filepath.Base(list[i].path))
		}
	}
	remaining := len(list) - len(removed)
	return removed, remaining, nil
}

// timeStampedName 生成备份文件名。时间戳带秒，同日多次备份不会互相覆盖。
func timeStampedName() string {
	return time.Now().Format("20060102-150405") + ".dump"
}
