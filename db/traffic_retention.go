package db

// TrafficEvidenceSourceIDs 返回被证据快照引用的原始流量 ID。
//
// 流量保留规则（2026-12-19）：命中漏洞的流量永不清理，其余超过保留期清掉。
// 证据快照在绑定发现时已经把请求/响应头复制进 PG，这里再把原始流量 ID 交还给
// 清理器保活，复核时仍能翻到原文。
func (d *DB) TrafficEvidenceSourceIDs() ([]string, error) {
	rows, err := d.Query(`SELECT DISTINCT source_traffic_id FROM traffic_evidence_snapshots
WHERE source_traffic_id <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
