package db

import (
	"fmt"
	"strings"
)

// POCCatalogEntry 是国产软件 POC 的分类与指纹对应元数据。
type POCCatalogEntry struct {
	ID             int64    `json:"id"`
	TemplateID     string   `json:"template_id"`
	Name           string   `json:"name"`
	Vendor         string   `json:"vendor"`
	Product        string   `json:"product"`
	Category       string   `json:"category"`
	Fingerprint    string   `json:"fingerprint"`
	Tags           []string `json:"tags"`
	CVEID          string   `json:"cve_id"`
	CNVDID         string   `json:"cnvd_id"`
	Severity       string   `json:"severity"`
	SourceRepo     string   `json:"source_repo"`
	SourceURL      string   `json:"source_url"`
	OriginalFormat string   `json:"original_format"`
	Confidence     string   `json:"confidence"`
	Enabled        bool     `json:"enabled"`
	Note           string   `json:"note"`
}

type POCCatalogFilter struct {
	Query       string
	Vendor      string
	Category    string
	Fingerprint string
	Confidence  string
	Page        int
	Size        int
}

type POCCatalogSummary struct {
	Total      int            `json:"total"`
	Enabled    int            `json:"enabled"`
	ByVendor   map[string]int `json:"by_vendor"`
	ByCategory map[string]int `json:"by_category"`
	ByFinger   map[string]int `json:"by_fingerprint"`
	ByConf     map[string]int `json:"by_confidence"`
}

const pocCatalogCols = `id, template_id, name, vendor, product, category, fingerprint,
       tags::text, cve_id, cnvd_id, severity, source_repo, source_url, original_format,
       confidence, enabled, note`

func scanPOCCatalog(row interface{ Scan(...any) error }) (POCCatalogEntry, error) {
	var e POCCatalogEntry
	var tags string
	err := row.Scan(&e.ID, &e.TemplateID, &e.Name, &e.Vendor, &e.Product, &e.Category, &e.Fingerprint,
		&tags, &e.CVEID, &e.CNVDID, &e.Severity, &e.SourceRepo, &e.SourceURL, &e.OriginalFormat,
		&e.Confidence, &e.Enabled, &e.Note)
	if err != nil {
		return e, err
	}
	e.Tags = decodeStringList(tags)
	return e, nil
}

func (d *DB) ListPOCCatalog(f POCCatalogFilter) ([]POCCatalogEntry, int, error) {
	where := []string{}
	args := []any{}
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + strings.ToLower(q) + "%"
		add(`(lower(name) LIKE $%d OR lower(template_id) LIKE $%d OR lower(vendor) LIKE $%d OR lower(category) LIKE $%d OR lower(fingerprint) LIKE $%d OR lower(cve_id) LIKE $%d OR lower(cnvd_id) LIKE $%d)`,
			like)
	}
	if v := strings.TrimSpace(f.Vendor); v != "" && v != "all" {
		add(`vendor = $%d`, v)
	}
	if v := strings.TrimSpace(f.Category); v != "" && v != "all" {
		add(`category = $%d`, v)
	}
	if v := strings.TrimSpace(f.Fingerprint); v != "" && v != "all" {
		add(`fingerprint = $%d`, v)
	}
	if v := strings.TrimSpace(f.Confidence); v != "" && v != "all" {
		add(`confidence = $%d`, v)
	}
	cond := ""
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM poc_catalog`+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	size := f.Size
	if size <= 0 || size > 200 {
		size = 50
	}
	page := f.Page
	if page < 0 {
		page = 0
	}
	rows, err := d.Query(`SELECT `+pocCatalogCols+` FROM poc_catalog`+cond+
		` ORDER BY (CASE confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END), vendor, name LIMIT $`+
		fmt.Sprint(len(args)+1)+` OFFSET $`+fmt.Sprint(len(args)+2),
		append(args, size, page*size)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []POCCatalogEntry{}
	for rows.Next() {
		e, err := scanPOCCatalog(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (d *DB) POCCatalogSummary() (POCCatalogSummary, error) {
	out := POCCatalogSummary{
		ByVendor:   map[string]int{},
		ByCategory: map[string]int{},
		ByFinger:   map[string]int{},
		ByConf:     map[string]int{},
	}
	if err := d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE enabled) FROM poc_catalog`).Scan(&out.Total, &out.Enabled); err != nil {
		return out, err
	}
	fill := func(col string, dst map[string]int) error {
		rows, err := d.Query(`SELECT ` + col + `, count(*) FROM poc_catalog GROUP BY 1 ORDER BY 2 DESC`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			dst[k] = n
		}
		return rows.Err()
	}
	for _, p := range []struct {
		col string
		dst map[string]int
	}{
		{"vendor", out.ByVendor}, {"category", out.ByCategory},
		{"fingerprint", out.ByFinger}, {"confidence", out.ByConf},
	} {
		if err := fill(p.col, p.dst); err != nil {
			return out, err
		}
	}
	return out, nil
}

// UpdatePOCCatalogEnabled 手动启用/停用某条本土 POC（同时同步 poc_templates.enabled）。
func (d *DB) UpdatePOCCatalogEnabled(templateID string, enabled bool) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE poc_catalog SET enabled=$2, updated_at=now() WHERE template_id=$1`, templateID, enabled); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE poc_templates SET enabled=$2, updated_at=now() WHERE template_id=$1`, templateID, enabled); err != nil {
		return err
	}
	return tx.Commit()
}

// UpsertPOCCatalog 写入/更新一条目录元数据（按 template_id 唯一）。
// CVE PoC 采集入库时同步调用：模板本身进 poc_templates，厂商/产品/归类/指纹进这里，
// 指纹匹配选模板时才有依据。
func (d *DB) UpsertPOCCatalog(e POCCatalogEntry) error {
	enabled := e.Enabled
	_, err := d.Exec(`
INSERT INTO poc_catalog(template_id, name, vendor, product, category, fingerprint, tags,
                        cve_id, cnvd_id, severity, source_repo, source_url, original_format,
                        confidence, enabled, note)
VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12,$13,$14,$15,$16)
ON CONFLICT (template_id) DO UPDATE SET
    name             = EXCLUDED.name,
    vendor           = EXCLUDED.vendor,
    product          = EXCLUDED.product,
    category         = EXCLUDED.category,
    fingerprint      = EXCLUDED.fingerprint,
    tags             = EXCLUDED.tags,
    cve_id           = EXCLUDED.cve_id,
    severity         = EXCLUDED.severity,
    source_repo      = EXCLUDED.source_repo,
    source_url       = EXCLUDED.source_url,
    original_format  = EXCLUDED.original_format,
    confidence       = EXCLUDED.confidence,
    updated_at       = now()`,
		e.TemplateID, e.Name, e.Vendor, e.Product, e.Category, e.Fingerprint,
		encodeStringList(e.Tags), e.CVEID, e.CNVDID, e.Severity, e.SourceRepo, e.SourceURL,
		e.OriginalFormat, e.Confidence, enabled, e.Note)
	return err
}
