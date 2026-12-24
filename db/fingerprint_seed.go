package db

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Domren/jingwei/fingerprint"
)

// SeedFingerprintRules 在指纹规则库为空时，用内置的 finger.yaml 初始化。
//
// 为什么放在启动期：规则文件已经嵌进二进制，但库可能是空的（全新部署、换库、
// 或历史上只跑过扫描没跑过导入）。空库时指纹识别会一声不响地一条都不命中，
// 表现为「指纹驱动漏扫静默失效」。这里只补空库——库内已有任何一行就跳过，
// 既不覆盖用户手工调整过的规则，也不在每次重启时重放近万条 upsert。
// 返回本次写入条数（库非空时为 0）。
func (d *DB) SeedFingerprintRules(raw []byte) (int, error) {
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM fingerprint_rules`).Scan(&total); err != nil {
		return 0, fmt.Errorf("count fingerprint_rules: %w", err)
	}
	if total > 0 {
		return 0, nil
	}
	rules, err := fingerprint.ParseYAML(raw)
	if err != nil {
		return 0, fmt.Errorf("parse embedded finger.yaml: %w", err)
	}
	if len(rules) == 0 {
		return 0, nil
	}
	// 单事务分批多值 INSERT：近万条规则逐条 Exec 会让启动卡十几秒；
	// 一次全拼进去又会顶到 PostgreSQL 65535 个绑定参数的上限，因此按批切。
	const batch = 200
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	inserted := 0
	for start := 0; start < len(rules); start += batch {
		end := start + batch
		if end > len(rules) {
			end = len(rules)
		}
		var sb strings.Builder
		sb.WriteString(`INSERT INTO fingerprint_rules (id, family, name, vendor, source, rule) VALUES `)
		args := make([]any, 0, (end-start)*6)
		for i, r := range rules[start:end] {
			if i > 0 {
				sb.WriteString(",")
			}
			n := len(args)
			fmt.Fprintf(&sb, "($%d,$%d,$%d,$%d,$%d,$%d::jsonb)", n+1, n+2, n+3, n+4, n+5, n+6)
			ruleJSON, _ := json.Marshal(r.Rule)
			args = append(args, r.ID, r.Family, r.Name, r.Vendor, "hephaestus", string(ruleJSON))
		}
		sb.WriteString(` ON CONFLICT (id) DO NOTHING`)
		res, err := tx.Exec(sb.String(), args...)
		if err != nil {
			return 0, fmt.Errorf("insert fingerprint rules: %w", err)
		}
		if n, err := res.RowsAffected(); err == nil {
			inserted += int(n)
		} else {
			inserted += end - start
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}
