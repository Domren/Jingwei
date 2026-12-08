package db

import (
	"database/sql"
	"errors"
	"time"
)

// ErrReportArtifactExists 表示这份报告已经登记过完全相同的字节。
//
// 它不是错误状态，而是「这次导出没有产生新东西」：内容寻址下 hash 相同就是
// 同一份交付物。调用方据此撤销自己刚加的 blob 引用即可，不要重复入库。
var ErrReportArtifactExists = errors.New("report artifact already recorded")

// ReportArtifact 是一次导出留档：报告字节住 blob，这里只留指针与元数据。
//
// 为什么要留档：报告一旦交给客户就成了对外结论，必须能回答「当时给他的是
// 哪一份」。只存生成参数不行——模板、证据、判定都可能变；只存文件也不行——
// 没有 sha 就无法证明手里的副本没被改过。
type ReportArtifact struct {
	ID           int64     `json:"id"`
	ReportID     int64     `json:"report_id"`
	BlobHash     string    `json:"blob_hash"`
	Size         int64     `json:"size"`
	FindingCount int       `json:"finding_count"`
	TemplateID   *int64    `json:"template_id,omitempty"`
	GeneratedAt  time.Time `json:"generated_at"`
	CreatedAt    time.Time `json:"created_at"`
}

// RecordReportArtifact 登记一次导出产物；同一 (报告, 字节) 只留一行。
//
// 先字节后指针的顺序由调用方保证（blob.Put 成功后才进来），这里只做登记：
// 反过来会让库里出现指向空路径的行，而页面看起来一切正常。
func (d *DB) RecordReportArtifact(a ReportArtifact) (ReportArtifact, error) {
	var tpl any
	if a.TemplateID != nil && *a.TemplateID > 0 {
		tpl = *a.TemplateID
	}
	err := d.QueryRow(`INSERT INTO report_artifacts(report_id, blob_hash, size, finding_count, template_id, generated_at)
		VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT (report_id, blob_hash) DO NOTHING
		RETURNING id, created_at`,
		a.ReportID, a.BlobHash, a.Size, a.FindingCount, tpl, a.GeneratedAt).
		Scan(&a.ID, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrReportArtifactExists
	}
	if err != nil {
		return a, err
	}
	return a, nil
}

// ListReportArtifacts 返回一份报告的导出留档（新的在前）。
func (d *DB) ListReportArtifacts(reportID int64, limit int) ([]ReportArtifact, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := d.Query(`SELECT id, report_id, blob_hash, size, finding_count, template_id, generated_at, created_at
		FROM report_artifacts WHERE report_id=$1 ORDER BY id DESC LIMIT $2`, reportID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReportArtifact
	for rows.Next() {
		var a ReportArtifact
		var tpl sql.NullInt64
		if err := rows.Scan(&a.ID, &a.ReportID, &a.BlobHash, &a.Size, &a.FindingCount, &tpl, &a.GeneratedAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		if tpl.Valid {
			a.TemplateID = &tpl.Int64
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// LatestReportArtifact 返回该报告最新一次导出的留档（没有则返回 nil）。
func (d *DB) LatestReportArtifact(reportID int64) (*ReportArtifact, error) {
	rows, err := d.ListReportArtifacts(reportID, 1)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}
