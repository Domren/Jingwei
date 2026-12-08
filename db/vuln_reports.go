package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var ErrVulnReportNotFound = errors.New("vuln report not found")
var ErrReportTemplateNotFound = errors.New("report template not found")

// ReportTemplate is a DOCX template used to render vulnerability reports.
//
// 字节住在 blob（BlobHash），Size 是字节数。FileData 只在存量行里还有值：
// 1.9.0 清库之后新上传一律不带 bytea，读路径先看 BlobHash 再退回 FileData。
type ReportTemplate struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Builtin   bool      `json:"builtin"`
	Size      int       `json:"size"`
	BlobHash  string    `json:"blob_hash,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// VulnReport aggregates a set of findings into one deliverable report.
type VulnReport struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	TemplateID *int64    `json:"template_id"`
	FindingIDs []int64   `json:"finding_ids"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (d *DB) ListReportTemplates() ([]*ReportTemplate, error) {
	rows, err := d.Query(`
SELECT id, name, builtin,
       CASE WHEN blob_hash <> '' THEN size ELSE COALESCE(octet_length(file_data), 0) END,
       COALESCE(blob_hash, ''), created_at
FROM report_templates ORDER BY builtin DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReportTemplate{}
	for rows.Next() {
		var t ReportTemplate
		if err := rows.Scan(&t.ID, &t.Name, &t.Builtin, &t.Size, &t.BlobHash, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// GetReportTemplateRef 读取模板引用：BlobHash 非空时字节在 blob 里，
// Legacy 只在存量行里给值。
//
// 为什么不再直接返回 []byte：模板是二进制大对象，每次都从 PG 读出来会让
// 列表/导出都背着几 MB 的 bytea 走；改由调用方按 hash 去 blob 取，并按需缓存。
func (d *DB) GetReportTemplateRef(id int64) (name, hash string, legacy []byte, size int64, err error) {
	var data []byte
	var h sql.NullString
	var sz sql.NullInt64
	err = d.QueryRow(`SELECT name, COALESCE(blob_hash, ''),
		file_data, CASE WHEN blob_hash <> '' THEN size ELSE COALESCE(octet_length(file_data),0) END
		FROM report_templates WHERE id=$1`, id).Scan(&name, &h, &data, &sz)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, 0, ErrReportTemplateNotFound
	}
	if err != nil {
		return "", "", nil, 0, err
	}
	if h.Valid {
		hash = h.String
	}
	if sz.Valid {
		size = sz.Int64
	}
	return name, hash, data, size, nil
}

// BuiltinReportTemplateRef returns the built-in template reference, if present.
func (d *DB) BuiltinReportTemplateRef() (id int64, hash string, legacy []byte, err error) {
	var data []byte
	var h sql.NullString
	err = d.QueryRow(`SELECT id, COALESCE(blob_hash, ''), file_data
		FROM report_templates WHERE builtin=true LIMIT 1`).Scan(&id, &h, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil, ErrReportTemplateNotFound
	}
	if h.Valid {
		hash = h.String
	}
	return id, hash, data, err
}

// UpsertBuiltinTemplateBlob 写入内置默认模板（幂等）。内置模板只可能有一行，
// 由 idx_report_templates_builtin 的部分唯一索引保证。
func (d *DB) UpsertBuiltinTemplateBlob(name, hash string, size int64) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO report_templates(name, builtin, blob_hash, size)
VALUES ($1, true, $2, $3)
ON CONFLICT ((builtin)) WHERE builtin DO UPDATE
SET name=EXCLUDED.name, blob_hash=EXCLUDED.blob_hash, size=EXCLUDED.size, file_data=NULL
RETURNING id`, name, hash, size).Scan(&id)
	return id, err
}

// CreateReportTemplateBlob 新增一份上传模板（非内置）。
func (d *DB) CreateReportTemplateBlob(name, hash string, size int64) (*ReportTemplate, error) {
	var t ReportTemplate
	err := d.QueryRow(`
INSERT INTO report_templates(name, builtin, blob_hash, size)
VALUES ($1, false, $2, $3)
RETURNING id, name, builtin, size, blob_hash, created_at`, name, hash, size).
		Scan(&t.ID, &t.Name, &t.Builtin, &t.Size, &t.BlobHash, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (d *DB) DeleteReportTemplate(id int64) error {
	res, err := d.Exec(`DELETE FROM report_templates WHERE id=$1 AND builtin=false`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrReportTemplateNotFound
	}
	return nil
}

func scanVulnReport(row interface{ Scan(...any) error }) (*VulnReport, error) {
	var r VulnReport
	var ids []byte
	var tpl sql.NullInt64
	if err := row.Scan(&r.ID, &r.Name, &tpl, &ids, &r.Status, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if tpl.Valid {
		r.TemplateID = &tpl.Int64
	}
	r.FindingIDs = []int64{}
	if len(ids) > 0 {
		_ = json.Unmarshal(ids, &r.FindingIDs)
	}
	return &r, nil
}

const vulnReportCols = `id, name, template_id, finding_ids, status, created_at, updated_at`

func (d *DB) ListVulnReports() ([]*VulnReport, error) {
	rows, err := d.Query(`SELECT ` + vulnReportCols + ` FROM vuln_reports ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*VulnReport{}
	for rows.Next() {
		r, err := scanVulnReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) GetVulnReport(id int64) (*VulnReport, error) {
	r, err := scanVulnReport(d.QueryRow(`SELECT `+vulnReportCols+` FROM vuln_reports WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrVulnReportNotFound
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (d *DB) CreateVulnReport(name string, templateID *int64, findingIDs []int64) (*VulnReport, error) {
	if findingIDs == nil {
		findingIDs = []int64{}
	}
	ids, _ := json.Marshal(findingIDs)
	r, err := scanVulnReport(d.QueryRow(`
INSERT INTO vuln_reports(name, template_id, finding_ids)
VALUES ($1, $2, $3::jsonb)
RETURNING `+vulnReportCols, name, templateID, string(ids)))
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (d *DB) UpdateVulnReport(id int64, name *string, templateID *int64, findingIDs []int64, status *string) (*VulnReport, error) {
	cur, err := d.GetVulnReport(id)
	if err != nil {
		return nil, err
	}
	if name != nil {
		cur.Name = *name
	}
	if templateID != nil {
		cur.TemplateID = templateID
	}
	if findingIDs != nil {
		cur.FindingIDs = findingIDs
	}
	if status != nil {
		cur.Status = *status
	}
	ids, _ := json.Marshal(cur.FindingIDs)
	r, err := scanVulnReport(d.QueryRow(`
UPDATE vuln_reports SET name=$2, template_id=$3, finding_ids=$4::jsonb, status=$5, updated_at=now()
WHERE id=$1 RETURNING `+vulnReportCols, id, cur.Name, cur.TemplateID, string(ids), cur.Status))
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (d *DB) DeleteVulnReport(id int64) error {
	_, err := d.DeleteVulnReportBlobs(id)
	return err
}

// DeleteVulnReportBlobs 删报告并返回其 report_artifacts 的 blob_hash（去重），
// 供调用方在删行后逐个 Release。旧 DeleteVulnReport 只删 vuln_reports 行，
// 留 report_artifacts 与 blob 引用成孤儿（F 核对表第 10 项）。
func (d *DB) DeleteVulnReportBlobs(id int64) ([]string, error) {
	rows, err := d.Query(`SELECT DISTINCT blob_hash FROM report_artifacts WHERE report_id=$1`, id)
	if err != nil {
		return nil, err
	}
	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return nil, err
		}
		hashes = append(hashes, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	res, err := d.Exec(`DELETE FROM vuln_reports WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrVulnReportNotFound
	}
	return hashes, nil
}

// ListVulnReportsPage 分页列报告（updated_at 倒序），供列表页翻页用。
// limit<=0 时退回全量，保证老调用方（导出/内部）行为不变。
func (d *DB) ListVulnReportsPage(limit, offset int) ([]*VulnReport, error) {
	if limit <= 0 {
		return d.ListVulnReports()
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := d.Query(`SELECT `+vulnReportCols+` FROM vuln_reports ORDER BY updated_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*VulnReport{}
	for rows.Next() {
		r, err := scanVulnReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountVulnReports 报告总数，配合分页算页数。
func (d *DB) CountVulnReports() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM vuln_reports`).Scan(&n)
	return n, err
}

// ArchiveUnassignedFindings 把所有「还没被任何报告收录」的有效发现追加到名为
// autoName 的报告里（不存在则创建）。返回本次新归档的条数。
//
// 目的：LLM 查出来的漏洞默认就该出现在漏洞报告栏，不该让用户先去发现页手工勾选。
// 这里用「懒归档」——列表页请求时顺带补齐，因此不需要在每条 finding 的写入路径
// 上挂勾子（那条链有 8+ 个调用点，侵入太大）。
//
// 误报/忽略/重复三类不进报告：报告是交付物，把噪音写进去只会让人重看一遍。
func (d *DB) ArchiveUnassignedFindings(autoName string) (int, error) {
	covered := map[int64]bool{}
	rrows, err := d.Query(`SELECT finding_ids FROM vuln_reports`)
	if err != nil {
		return 0, err
	}
	for rrows.Next() {
		var raw []byte
		if err := rrows.Scan(&raw); err != nil {
			rrows.Close()
			return 0, err
		}
		var ids []int64
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &ids)
		}
		for _, id := range ids {
			covered[id] = true
		}
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return 0, err
	}
	rrows.Close()

	frows, err := d.Query(`
SELECT id FROM findings
WHERE status NOT IN ('false_positive','ignored','duplicate')
ORDER BY id`)
	if err != nil {
		return 0, err
	}
	var add []int64
	for frows.Next() {
		var id int64
		if err := frows.Scan(&id); err != nil {
			frows.Close()
			return 0, err
		}
		if !covered[id] {
			add = append(add, id)
		}
	}
	if err := frows.Err(); err != nil {
		frows.Close()
		return 0, err
	}
	frows.Close()
	if len(add) == 0 {
		return 0, nil
	}

	// 找同名自动汇总报告；有多条时取最早的一条，避免越滚越多。
	var rid int64
	var curRaw []byte
	err = d.QueryRow(`SELECT id, finding_ids FROM vuln_reports WHERE name=$1 ORDER BY id LIMIT 1`, autoName).Scan(&rid, &curRaw)
	if errors.Is(err, sql.ErrNoRows) {
		if _, cerr := d.CreateVulnReport(autoName, nil, add); cerr != nil {
			return 0, cerr
		}
		return len(add), nil
	}
	if err != nil {
		return 0, err
	}
	var cur []int64
	if len(curRaw) > 0 {
		_ = json.Unmarshal(curRaw, &cur)
	}
	merged := append(cur, add...)
	mergedJSON, _ := json.Marshal(merged)
	if _, uerr := d.Exec(`UPDATE vuln_reports SET finding_ids=$2::jsonb, updated_at=now() WHERE id=$1`, rid, string(mergedJSON)); uerr != nil {
		return 0, uerr
	}
	return len(add), nil
}
