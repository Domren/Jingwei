package db

import (
	"encoding/json"
	"net/url"
	"strings"
)

// SaveFingerprintRule  upsert 一条指纹规则。
func (d *DB) SaveFingerprintRule(id, family, name, vendor, source string, rule []string) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	b, _ := json.Marshal(rule)
	_, err := d.Exec(`
INSERT INTO fingerprint_rules (id, family, name, vendor, source, rule)
VALUES ($1,$2,$3,$4,$5,$6::jsonb)
ON CONFLICT (id) DO UPDATE SET
  family=EXCLUDED.family, name=EXCLUDED.name, vendor=EXCLUDED.vendor,
  source=EXCLUDED.source, rule=EXCLUDED.rule, enabled=true`, id, family, name, vendor, source, string(b))
	return err
}

// CountFingerprintRules 返回规则库条数。
func (d *DB) CountFingerprintRules() (int, error) {
	var n int
	err := d.QueryRow(`SELECT COUNT(*) FROM fingerprint_rules WHERE enabled`).Scan(&n)
	return n, err
}

// LoadFingerprintRules 读取启用规则（每次扫描前加载；近万条内存占用约几 MB）。
func (d *DB) LoadFingerprintRules() ([]FingerprintRule, error) {
	rows, err := d.Query(`SELECT id, family, name, vendor, rule::text FROM fingerprint_rules WHERE enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FingerprintRule, 0, 10000)
	for rows.Next() {
		var r FingerprintRule
		var raw string
		if err := rows.Scan(&r.ID, &r.Family, &r.Name, &r.Vendor, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &r.Rule)
		out = append(out, r)
	}
	return out, rows.Err()
}

type FingerprintRule struct {
	ID     string
	Family string
	Name   string
	Vendor string
	Rule   []string
}

// SaveAssetFingerprint 落一条资产指纹观察（重复观察覆盖 evidence，便于重扫刷新）。
func (d *DB) SaveAssetFingerprint(assetID int64, url, product, version, family string, locations []string, evidence, state string) error {
	if strings.TrimSpace(product) == "" {
		return nil
	}
	_, err := d.Exec(`
INSERT INTO asset_fingerprints (asset_id, url, product, version, family, locations, evidence, state, observed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
ON CONFLICT (asset_id, url, product) DO UPDATE SET
  version=EXCLUDED.version, family=EXCLUDED.family, locations=EXCLUDED.locations,
  evidence=EXCLUDED.evidence, state=EXCLUDED.state, observed_at=now()`,
		assetID, url, product, version, family, pqTextArray(locations), evidence, state)
	return err
}

// AssetFingerprintProducts 返回某任务资产上观察到的产品名（去重、小写）。
func (d *DB) AssetFingerprintProducts(taskID string) ([]string, error) {
	rows, err := d.Query(`
SELECT DISTINCT lower(af.product)
FROM asset_fingerprints af
JOIN task_asset_links l ON l.asset_id = af.asset_id
WHERE l.task_id::text = $1 AND af.state='hit'`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// POCVersionRanges 返回每个 POC 的版本区间（空串表示不限）。S2 用它做版本过滤。
func (d *DB) POCVersionRanges() (map[int64][2]string, error) {
	rows, err := d.Query(`SELECT id, COALESCE(version_min, ''), COALESCE(version_max, '') FROM poc_templates WHERE enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][2]string{}
	for rows.Next() {
		var id int64
		var lo, hi string
		if err := rows.Scan(&id, &lo, &hi); err != nil {
			return nil, err
		}
		out[id] = [2]string{lo, hi}
	}
	return out, rows.Err()
}

// FingerprintProductsByURL 返回该 URL 所在主机上命中的指纹 product（小写）。
//
// 指纹是按具体 URL 存的（http://host/path），而注入任务拿到的是目标根地址，
// 所以按 scheme://host 前缀匹配——同一个站点不同路径上的技术栈通常一致。
//
// 只取 state=hit 的记录：confirmed / suspected 的可信度不够，拿来选壳模板会选错。
func (d *DB) FingerprintProductsByURL(rawURL string) ([]string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, nil
	}
	prefix := u.Scheme + "://" + u.Host
	rows, err := d.Query(`SELECT DISTINCT lower(product) FROM asset_fingerprints
WHERE state=hit AND (url = $1 OR url LIKE $2)`, rawURL, prefix+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
