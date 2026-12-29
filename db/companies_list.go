package db

// companies_list.go —— 企业列表的批量取数。
//
// 原 ListCompanies 有两处性能问题，在企业数上千 + 机器高负载时会直接让前端超时：
//
//  1. N+1 查询：拿到企业列表后 for 循环逐个调 GetScope(id)，1413 家企业就是 1413 次
//     数据库往返。单次查询本身有索引、只要几十微秒，但每次往返在 2 核机器满载时
//     要几十毫秒——实测整个接口 97.7 秒，前端 get() 默认 12 秒超时，请求被中止，
//     loadMeta 的 catch 静默保留空快照，于是「企业」页显示为空。
//
//     company_scope 全表只有 2265 行，一次取回再按 company_id 分组即可，
//     往返从 1413 次降到 1 次。
//
//  2. LEFT JOIN assets + COUNT(DISTINCT a.id) + GROUP BY：要把 16 万行 assets 全扫一遍
//     再聚合。改成相关子查询，走 idx_av2_company 索引按企业计数。
//
// 两处都不改变返回结构与语义，只改取数方式。

// ListCompaniesFast 批量取企业列表（含范围规则与资产数）。
//
// 与 ListCompanies 返回结构完全一致，可直接替换。
func (s *CompanyStore) ListCompaniesFast() ([]*CompanyWithScope, error) {
	rows, err := s.db.Query(`
SELECT c.id, c.name, c.nkey, c.logo, c.created_at::text, c.updated_at::text,
       (SELECT count(*) FROM assets a WHERE a.company_id = c.id) AS asset_count
FROM companies c
ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*CompanyWithScope
	byID := map[int64]*CompanyWithScope{}
	for rows.Next() {
		cws := &CompanyWithScope{}
		if err := rows.Scan(&cws.ID, &cws.Name, &cws.NKey, &cws.Logo,
			&cws.CreatedAt, &cws.UpdatedAt, &cws.AssetCount); err != nil {
			return nil, err
		}
		// Scope 保持非 nil：前端按数组处理，nil 会让 map/filter 崩。
		cws.Scope = []ScopeRule{}
		out = append(out, cws)
		byID[cws.ID] = cws
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}

	// 一次取回全部范围规则，按 company_id 分组。
	// 企业上万时这仍是全表扫描，但 company_scope 是「一个企业几条规则」的小表
	// （生产 2265 行），比 N 次往返便宜几个数量级。
	srows, err := s.db.Query(`
SELECT id, company_id, kind,
       COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), raw, COALESCE(reason,'')
FROM company_scope
ORDER BY company_id, id`)
	if err != nil {
		return nil, err
	}
	defer srows.Close()
	for srows.Next() {
		r := ScopeRule{}
		if err := srows.Scan(&r.ID, &r.CompanyID, &r.Kind,
			&r.Domain, &r.Net, &r.Value, &r.Raw, &r.Reason); err != nil {
			return nil, err
		}
		if cws, ok := byID[r.CompanyID]; ok {
			cws.Scope = append(cws.Scope, r)
		}
		// 范围规则的 company_id 指向已删除企业时直接丢弃，与原实现一致
		// （原实现只查本企业，不会带出孤儿规则）。
	}
	if err := srows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
