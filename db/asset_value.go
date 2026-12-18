package db

// 资产价值分层与蜜罐标记（2026-12-18）。
// value_tier: high / medium / low / honeypot；is_honeypot=true 的资产后续扫描直接跳过。

// MarkHostValue 给某个 IP 关联的全部资产打上价值分层 / 蜜罐标记。
func (s *AssetStore) MarkHostValue(ip, tier string, honeypot bool, openPorts int) error {
	if ip == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE assets
		SET value_tier = $2, is_honeypot = $3, open_port_count = $4, updated_at = now()
		WHERE ip = $1`, ip, tier, honeypot, openPorts)
	return err
}

// HoneypotTargets 返回已标记为蜜罐的 IP 与域名集合，扫描前据此跳过。
func (s *AssetStore) HoneypotTargets() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT DISTINCT host FROM (
		SELECT ip AS host FROM assets WHERE is_honeypot = true AND ip IS NOT NULL
		UNION
		SELECT domain AS host FROM assets WHERE is_honeypot = true AND domain IS NOT NULL
	) t`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		if h != "" {
			out[h] = true
		}
	}
	return out, rows.Err()
}
