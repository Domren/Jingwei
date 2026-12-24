package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log"
	"path"
	"sort"
	"strings"
)

// 迁移机制的两层分工，必须一起看才有意义：
//
//   - db/schema.sql 是**当下完整的权威 DDL**，幂等执行（全部 IF NOT EXISTS），
//     负责把任何库（空库、老库、被手工改过的库）拉到当前形态。
//   - db/migrations/*.sql 是**增量与版本账本**，只解决"这次到底应用了哪一版、
//     有没有人偷偷改过历史迁移"这两个 schema.sql 回答不了的问题。
//
// 所以 0001_baseline.sql 不建表（全量 DDL 由 schema.sql 承担），它只是把
// "当前形态"登记为基线；真正的变更从 0002 起追加。把 schema.sql 复制成
// 0001 会造成两份 DDL 并行维护、迟早漂移，因此刻意不这么做。
//
//go:embed migrations/*.sql
var migrationFS embed.FS

const schemaMigrationsDDL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version    TEXT PRIMARY KEY,
  checksum   TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
)`

type migration struct {
	Version  string
	Checksum string
	Body     string
}

// loadMigrations 读取嵌入的迁移文件并按文件名排序（文件名即版本序）。
func loadMigrations() ([]migration, error) {
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]migration, 0, len(names))
	for _, n := range names {
		raw, err := migrationFS.ReadFile(n)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		out = append(out, migration{
			Version:  strings.TrimSuffix(path.Base(n), ".sql"),
			Checksum: hex.EncodeToString(sum[:]),
			Body:     string(raw),
		})
	}
	return out, nil
}

// applyMigrations 在 schema 建好之后登记/执行增量迁移，返回本次新应用的版本号。
//
// 三条规则：
//  1. 已记录的版本**校验 checksum** —— 内容被改过就报错，逼调用方新增迁移而不是
//     回头改历史（历史迁移一旦执行过，改它等于让不同环境的库形态悄悄分叉）。
//  2. 每个未应用的迁移单独一个事务：SQL 与账本记录要么一起成立，要么一起回滚。
//  3. 只有注释的迁移（如 0001 baseline）不执行 SQL，仅登记。
func applyMigrations(ctx context.Context, conn *sql.Conn) ([]string, error) {
	if _, err := conn.ExecContext(ctx, schemaMigrationsDDL); err != nil {
		return nil, fmt.Errorf("创建 schema_migrations 失败: %w", err)
	}

	appliedBefore := make(map[string]string)
	rows, err := conn.QueryContext(ctx, `SELECT version, checksum FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("读取 schema_migrations 失败: %w", err)
	}
	for rows.Next() {
		var v, c string
		if err := rows.Scan(&v, &c); err != nil {
			rows.Close()
			return nil, err
		}
		appliedBefore[v] = c
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	migrations, err := loadMigrations()
	if err != nil {
		return nil, fmt.Errorf("读取内置迁移失败: %w", err)
	}

	var applied []string
	for _, m := range migrations {
		if old, ok := appliedBefore[m.Version]; ok {
			if old != m.Checksum {
				return applied, fmt.Errorf("迁移 %s 内容被修改（库内 %s，当前 %s）：历史迁移必须不可变，请新增一个迁移文件", m.Version, shortSum(old), shortSum(m.Checksum))
			}
			continue
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return applied, fmt.Errorf("开启迁移事务失败: %w", err)
		}
		if hasStatements(m.Body) {
			if _, err := tx.ExecContext(ctx, m.Body); err != nil {
				_ = tx.Rollback()
				return applied, fmt.Errorf("执行迁移 %s 失败: %w", m.Version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, m.Version, m.Checksum); err != nil {
			_ = tx.Rollback()
			return applied, fmt.Errorf("登记迁移 %s 失败: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return applied, fmt.Errorf("提交迁移 %s 失败: %w", m.Version, err)
		}
		applied = append(applied, m.Version)
	}
	return applied, nil
}

// hasStatements 判断迁移体里是否有真实语句（排除空行与 -- 注释）。
func hasStatements(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "--") {
			continue
		}
		return true
	}
	return false
}

func shortSum(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// logAppliedMigrations 打印本次应用的迁移，供启动日志留痕。
func logAppliedMigrations(applied []string) {
	if len(applied) == 0 {
		return
	}
	log.Printf("[db] 已应用迁移: %s", strings.Join(applied, ", "))
}
