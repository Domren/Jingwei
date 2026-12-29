package db

// asset_filter.go —— 资产搜索 / 多维筛选 / 导出。
//
// 现状（改动前）：资产列表只有三条路径——按 type 分页、按 company_id、按 task_id，
// 另有一个需要懂语法的 DSL 搜索。缺关键词搜索、缺多维筛选、完全没有导出。
// 161431 条资产只能一页页翻。
//
// 这里加一层「结构化筛选」：关键词 + 多个可选维度，列表与导出共用同一套条件，
// 保证「导出的就是页面上筛出来的」。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// AssetFilter 是资产列表与导出共用的筛选条件。零值表示该维度不筛。
type AssetFilter struct {
	// Keyword 关键词：对域名/IP/URL/标题/服务名/应用名/ICP/包名做不区分大小写的包含匹配。
	Keyword string
	// Type 资产类型（root_domain / ip / subdomain / app / service / endpoint）。
	Type string
	// CompanyID 归属企业。
	CompanyID int64
	// TaskID 归属任务（命中 task_ids 数组）。
	TaskID int64
	// ValueTier 价值分级（assets.value_tier）。
	ValueTier string
	// StatusClass 状态码区间：2xx / 3xx / 4xx / 5xx。
	StatusClass string
	// Port 端口精确匹配。
	Port int
	// Tech 技术栈包含（命中 technologies 数组，忽略大小写）。
	Tech string
	// ServiceType 服务类型精确匹配（http / https / tcp 等）。
	ServiceType string
	// Honeypot 蜜罐筛选："" 不筛 / "only" 只看蜜罐 / "exclude" 排除蜜罐。
	Honeypot string
	// HasFinding 只看已绑定漏洞的资产。
	HasFinding bool
	// Sort 排序：last_seen（默认）/ id / value / findings。
	Sort string
}

// AssetRow 是带归属企业名的资产行，列表与导出都用它。
type AssetRow struct {
	*Asset
	// CompanyName 是归属企业名（company_id 为空时为空串）。
	CompanyName string `json:"company_name,omitempty"`
	// FindingCount 是该资产已绑定的漏洞数。
	FindingCount int `json:"finding_count"`
}

// filterWhere 构造 WHERE 子句并追加参数。返回的字符串以 " WHERE " 开头，无条件时为空串。
func (s *AssetStore) filterWhere(f AssetFilter, args *[]any) string {
	conds := []string{}

	add := func(cond string, vals ...any) {
		for _, v := range vals {
			*args = append(*args, v)
		}
		conds = append(conds, fmt.Sprintf(cond, len(*args)))
	}

	if t := strings.TrimSpace(f.Type); t != "" {
		add("a.type = $%d", t)
	}
	if f.CompanyID > 0 {
		add("a.company_id = $%d", f.CompanyID)
	}
	if f.TaskID > 0 {
		add("$%d = ANY(a.task_ids)", f.TaskID)
	}
	if v := strings.TrimSpace(f.ValueTier); v != "" {
		add("a.value_tier = $%d", v)
	}
	if f.Port > 0 {
		add("a.port = $%d", f.Port)
	}
	if v := strings.TrimSpace(f.ServiceType); v != "" {
		add("a.service_type = $%d", v)
	}
	switch f.StatusClass {
	case "2xx":
		conds = append(conds, "a.status_code BETWEEN 200 AND 299")
	case "3xx":
		conds = append(conds, "a.status_code BETWEEN 300 AND 399")
	case "4xx":
		conds = append(conds, "a.status_code BETWEEN 400 AND 499")
	case "5xx":
		conds = append(conds, "a.status_code >= 500")
	}
	switch f.Honeypot {
	case "only":
		conds = append(conds, "a.is_honeypot IS TRUE")
	case "exclude":
		conds = append(conds, "a.is_honeypot IS NOT TRUE")
	}
	if v := strings.TrimSpace(f.Tech); v != "" {
		// technologies 是 text[]，用 EXISTS 逐元素 ILIKE，避免 array_to_string 的转义问题。
		add(`EXISTS (SELECT 1 FROM unnest(a.technologies) AS t WHERE t ILIKE '%%' || $%d || '%%')`, v)
	}
	if kw := strings.TrimSpace(f.Keyword); kw != "" {
		// 关键词覆盖所有「可读标识」字段。用 ILIKE 而非全文索引：资产表 16 万行，
		// 且关键词往往是域名片段（无法走前缀索引），实测 ILIKE 全表扫描在 2 核机器上
		// 约 200-400ms，可接受；换来的是「搜 66nao 就能命中 www.66nao.com」这类体验。
		*args = append(*args, "%"+kw+"%")
		p := len(*args)
		conds = append(conds, fmt.Sprintf(`(
			a.domain ILIKE $%d OR a.root_domain ILIKE $%d OR a.ip ILIKE $%d OR
			a.url ILIKE $%d OR a.page_title ILIKE $%d OR a.service_name ILIKE $%d OR
			a.app_name ILIKE $%d OR a.bundle_id ILIKE $%d OR a.icp ILIKE $%d OR
			a.app_icp ILIKE $%d OR a.c_segment::text ILIKE $%d OR a.method ILIKE $%d
		)`, p, p, p, p, p, p, p, p, p, p, p, p))
	}
	if f.HasFinding {
		conds = append(conds, "EXISTS (SELECT 1 FROM finding_assets fa WHERE fa.asset_id = a.id)")
	}

	if len(conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(conds, " AND ")
}

// filterOrder 构造 ORDER BY。
func filterOrder(sort string) string {
	switch sort {
	case "id":
		return " ORDER BY a.id DESC"
	case "value":
		// 价值分级高的在前；同级按最近活跃。
		return ` ORDER BY CASE a.value_tier
			WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
			WHEN 'low' THEN 3 ELSE 4 END, a.last_seen DESC, a.id DESC`
	case "findings":
		return " ORDER BY finding_count DESC, a.last_seen DESC, a.id DESC"
	default:
		return " ORDER BY a.last_seen DESC, a.id DESC"
	}
}

// filterSelect 是列表/导出共用的 SELECT。
//
// 用 LEFT JOIN companies 取归属企业名，用子查询取漏洞数——两者都不改变行数
// （finding_assets.asset_id 可能有重复，故用 count(DISTINCT finding_id)）。
const filterSelect = `SELECT
	a.id, a.type, a.company_id, array_to_json(a.task_ids)::text,
	COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
	COALESCE(a.c_segment::text,''), a.port,
	COALESCE(a.icp,''), array_to_json(a.bound_domains)::text, array_to_json(a.open_ports)::text, COALESCE(a.record_type,''),
	array_to_json(a.record_value)::text, COALESCE(a.bundle_id,''), COALESCE(a.app_name,''),
	COALESCE(a.category,''), COALESCE(a.app_description,''), COALESCE(a.app_icp,''),
	COALESCE(a.url,''), COALESCE(a.service_type,''), COALESCE(a.service_name,''),
	COALESCE(a.favicon_mmh3,''), a.status_code, a.content_length,
	COALESCE(a.page_title,''), array_to_json(a.technologies)::text, array_to_json(a.auth)::text,
	COALESCE(a.method,''), array_to_json(a.params)::text, a.extra, a.last_seen::text,
	COALESCE(c.name,''),
	(SELECT count(DISTINCT fa.finding_id) FROM finding_assets fa WHERE fa.asset_id = a.id)
FROM assets a
LEFT JOIN companies c ON c.id = a.company_id`

// CountFiltered 返回符合筛选条件的资产总数。
func (s *AssetStore) CountFiltered(f AssetFilter) (int, error) {
	args := []any{}
	q := "SELECT count(*) FROM assets a" + s.filterWhere(f, &args)
	var n int
	err := s.db.QueryRow(q, args...).Scan(&n)
	return n, err
}

// QueryFiltered 按筛选条件分页取资产（带归属企业名与漏洞数）。
// limit <= 0 表示不分页（导出用，但仍受 ExportFiltered 的上限保护）。
func (s *AssetStore) QueryFiltered(f AssetFilter, limit, offset int) ([]*AssetRow, error) {
	if offset < 0 {
		offset = 0
	}
	args := []any{}
	q := filterSelect + s.filterWhere(f, &args) + filterOrder(f.Sort)
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		q += fmt.Sprintf(" OFFSET $%d", len(args))
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFilteredAssetRows(rows)
}

// ExportFiltered 按筛选条件取全量资产用于导出。
// maxRows 是硬上限，防止一次导出把 16 万行全部拉进内存。
func (s *AssetStore) ExportFiltered(f AssetFilter, maxRows int) ([]*AssetRow, error) {
	if maxRows <= 0 {
		maxRows = 50000
	}
	return s.QueryFiltered(f, maxRows, 0)
}

// scanFilteredAssetRows 扫描 filterSelect 的结果集。
// 列顺序与 scanAssets 一致，末尾多出 company_name 与 finding_count 两列。
func scanFilteredAssetRows(rows *sql.Rows) ([]*AssetRow, error) {
	var out []*AssetRow
	for rows.Next() {
		a := &Asset{}
		var taskIDsRaw, boundDomainsRaw, openPortsRaw, recordValueRaw, techsRaw, authRaw, paramsRaw, extraRaw []byte
		var port, statusCode, contentLength, companyID sql.NullInt64
		var companyName string
		var findingCount int
		if err := rows.Scan(
			&a.ID, &a.Type, &companyID, &taskIDsRaw,
			&a.Domain, &a.RootDomain, &a.IP, &a.CSegment, &port,
			&a.ICP, &boundDomainsRaw, &openPortsRaw, &a.RecordType,
			&recordValueRaw, &a.BundleID, &a.AppName,
			&a.Category, &a.AppDescription, &a.AppICP,
			&a.URL, &a.ServiceType, &a.ServiceName,
			&a.FaviconMMH3, &statusCode, &contentLength,
			&a.PageTitle, &techsRaw, &authRaw,
			&a.Method, &paramsRaw, &extraRaw, &a.LastSeen,
			&companyName, &findingCount,
		); err != nil {
			return nil, err
		}
		if companyID.Valid {
			cid := companyID.Int64
			a.CompanyID = &cid
		}
		if port.Valid {
			p := int(port.Int64)
			a.Port = &p
		}
		if statusCode.Valid {
			sc := int(statusCode.Int64)
			a.StatusCode = &sc
		}
		if contentLength.Valid {
			cl := contentLength.Int64
			a.ContentLength = &cl
		}
		if len(taskIDsRaw) > 0 {
			_ = json.Unmarshal(taskIDsRaw, &a.TaskIDs)
		}
		if len(boundDomainsRaw) > 0 {
			_ = json.Unmarshal(boundDomainsRaw, &a.BoundDomains)
		}
		if len(openPortsRaw) > 0 {
			_ = json.Unmarshal(openPortsRaw, &a.OpenPorts)
		}
		if len(recordValueRaw) > 0 {
			_ = json.Unmarshal(recordValueRaw, &a.RecordValue)
		}
		if len(techsRaw) > 0 {
			_ = json.Unmarshal(techsRaw, &a.Technologies)
		}
		if len(authRaw) > 0 {
			_ = json.Unmarshal(authRaw, &a.Auth)
		}
		if len(paramsRaw) > 0 {
			_ = json.Unmarshal(paramsRaw, &a.Params)
		}
		if len(extraRaw) > 0 {
			_ = json.Unmarshal(extraRaw, &a.Extra)
		}
		out = append(out, &AssetRow{Asset: a, CompanyName: companyName, FindingCount: findingCount})
	}
	return out, rows.Err()
}

// AssetFilterFacets 返回筛选器各维度的可选值与计数，供前端下拉框使用。
func (s *AssetStore) AssetFilterFacets() (map[string]any, error) {
	out := map[string]any{}

	// 类型分布
	types := []map[string]any{}
	rows, err := s.db.Query(`SELECT type, count(*) FROM assets GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			rows.Close()
			return nil, err
		}
		types = append(types, map[string]any{"value": t, "count": n})
	}
	rows.Close()
	out["types"] = types

	// 价值分级
	tiers := []map[string]any{}
	rows, err = s.db.Query(`SELECT COALESCE(value_tier,''), count(*) FROM assets GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			rows.Close()
			return nil, err
		}
		if v == "" {
			continue
		}
		tiers = append(tiers, map[string]any{"value": v, "count": n})
	}
	rows.Close()
	out["value_tiers"] = tiers

	// 服务类型
	sts := []map[string]any{}
	rows, err = s.db.Query(`SELECT COALESCE(service_type,''), count(*) FROM assets
		WHERE service_type IS NOT NULL AND service_type <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 30`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			rows.Close()
			return nil, err
		}
		sts = append(sts, map[string]any{"value": v, "count": n})
	}
	rows.Close()
	out["service_types"] = sts

	// 技术栈 Top 30
	techs := []map[string]any{}
	rows, err = s.db.Query(`SELECT t, count(*) FROM assets a, unnest(a.technologies) AS t
		GROUP BY 1 ORDER BY 2 DESC LIMIT 30`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			rows.Close()
			return nil, err
		}
		techs = append(techs, map[string]any{"value": v, "count": n})
	}
	rows.Close()
	out["technologies"] = techs

	// 状态码区间
	classes := []map[string]any{}
	rows, err = s.db.Query(`SELECT
		CASE WHEN status_code BETWEEN 200 AND 299 THEN '2xx'
		     WHEN status_code BETWEEN 300 AND 399 THEN '3xx'
		     WHEN status_code BETWEEN 400 AND 499 THEN '4xx'
		     WHEN status_code >= 500 THEN '5xx' ELSE 'other' END AS cls,
		count(*) FROM assets WHERE status_code IS NOT NULL GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			rows.Close()
			return nil, err
		}
		classes = append(classes, map[string]any{"value": v, "count": n})
	}
	rows.Close()
	out["status_classes"] = classes

	return out, nil
}
