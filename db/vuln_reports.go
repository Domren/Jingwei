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
type ReportTemplate struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Builtin   bool      `json:"builtin"`
	Size      int       `json:"size"`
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
SELECT id, name, builtin, octet_length(file_data), created_at
FROM report_templates ORDER BY builtin DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReportTemplate{}
	for rows.Next() {
		var t ReportTemplate
		if err := rows.Scan(&t.ID, &t.Name, &t.Builtin, &t.Size, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

func (d *DB) GetReportTemplateData(id int64) (name string, data []byte, err error) {
	err = d.QueryRow(`SELECT name, file_data FROM report_templates WHERE id=$1`, id).Scan(&name, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrReportTemplateNotFound
	}
	return name, data, err
}

// BuiltinReportTemplate returns the built-in template, if present.
func (d *DB) BuiltinReportTemplate() (id int64, data []byte, err error) {
	err = d.QueryRow(`SELECT id, file_data FROM report_templates WHERE builtin=true LIMIT 1`).Scan(&id, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, ErrReportTemplateNotFound
	}
	return id, data, err
}

func (d *DB) UpsertBuiltinTemplate(name string, data []byte) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO report_templates(name, builtin, file_data)
VALUES ($1, true, $2)
ON CONFLICT ((builtin)) WHERE builtin DO UPDATE SET name=EXCLUDED.name, file_data=EXCLUDED.file_data
RETURNING id`, name, data).Scan(&id)
	return id, err
}

func (d *DB) CreateReportTemplate(name string, data []byte) (*ReportTemplate, error) {
	var t ReportTemplate
	err := d.QueryRow(`
INSERT INTO report_templates(name, builtin, file_data)
VALUES ($1, false, $2)
RETURNING id, name, builtin, octet_length(file_data), created_at`, name, data).
		Scan(&t.ID, &t.Name, &t.Builtin, &t.Size, &t.CreatedAt)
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
	res, err := d.Exec(`DELETE FROM vuln_reports WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrVulnReportNotFound
	}
	return nil
}
