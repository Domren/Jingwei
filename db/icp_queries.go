package db

// ICP 备案查询历史。
//
// 背景（2026-12-07）：ICP 查询页原本是纯前端工具，查询结果只活在浏览器内存里，
// 刷新即丢；而查询本身已经落库（companies / assets），于是「查到的企业资产不出现在
// ICP 功能里」。这张表把每次查询留痕，页面进来先回放历史，前端与库内是同一份事实。
//
// R26（2026-12-07）：回放改成分页（默认 50 条/页，不设总数上限），与 POC 库/任务页
// 一致，避免历史一多就整页铺满。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ICPQueryRecord is one persisted ICP lookup for a company.
type ICPQueryRecord struct {
	ID         int64           `json:"id"`
	Company    string          `json:"company"`    // 查询时用的企业名
	QueryName  string          `json:"query_name"` // 工信部返回的规范名（可能与输入不同）
	Total      int             `json:"total"`
	NoRecord   bool            `json:"no_record"`
	Domains    []string        `json:"domains"`
	Registered int             `json:"registered"` // 本次落库的资产条数
	Records    json.RawMessage `json:"records,omitempty"`
	Note       string          `json:"note,omitempty"`
	Error      string          `json:"error,omitempty"`
	Source     string          `json:"source,omitempty"`  // ui / tool / prescan / batch
	TaskID     int64           `json:"task_id,omitempty"` // 触发本次查询的任务（0=不在任务内）
	CreatedAt  string          `json:"created_at"`
}

// 列变更统一写在 schema.sql（每次 Open 都会应用），这里不再保留重复的迁移常量。

// SaveICPQuery appends one lookup result (success or failure) to the history.
func (d *DB) SaveICPQuery(rec *ICPQueryRecord) error {
	if d == nil || rec == nil || strings.TrimSpace(rec.Company) == "" {
		return nil
	}
	nkey := companyNKey(rec.Company)
	domains := rec.Domains
	if domains == nil {
		domains = []string{}
	}
	var records any
	if len(rec.Records) > 0 {
		records = string(rec.Records)
	}
	_, err := d.Exec(`
INSERT INTO icp_queries (company, nkey, query_name, total, no_record, domains, registered, records, note, error, source, task_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12)`,
		strings.TrimSpace(rec.Company), nkey, rec.QueryName, rec.Total, rec.NoRecord,
		pqTextArray(domains), rec.Registered, records, rec.Note, rec.Error,
		strings.TrimSpace(rec.Source), rec.TaskID)
	return err
}

// icpQueryBase 只到「每企业最新一条」为止，不带你 ORDER BY——
// 调用方要拼 WHERE（结果筛选）再拼 ORDER BY/LIMIT，否则 WHERE 落在 ORDER BY 后面就是语法错误。
const icpQueryBase = `
SELECT id, company, COALESCE(query_name, ''), total, no_record, domains,
       COALESCE(registered, 0), COALESCE(records::text, ''), COALESCE(note, ''),
       COALESCE(error, ''), COALESCE(source, ''), COALESCE(task_id, 0), created_at
FROM (
    SELECT DISTINCT ON (nkey) *
    FROM icp_queries
    ORDER BY nkey, created_at DESC
) t`

// ListICPQueries returns the freshest lookup per company, newest first (无分页，兼容旧调用).
func (d *DB) ListICPQueries(limit int) ([]ICPQueryRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := d.Query(icpQueryBase+" ORDER BY created_at DESC LIMIT $1", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanICPQueries(rows)
}

// icpResultWhere 把「结果」筛选翻成 SQL 条件。result：
//
//	record    —— 有备案（有域名）
//	no_record —— 确认无备案
//	error     —— 查询失败
//	其它/空   —— 全部
func icpResultWhere(result string) string {
	switch result {
	case "record":
		return " WHERE array_length(domains,1) > 0"
	case "no_record":
		return " WHERE COALESCE(array_length(domains,1),0) = 0 AND COALESCE(error,'') = ''"
	case "error":
		return " WHERE COALESCE(error,'') <> ''"
	default:
		return ""
	}
}

// ListICPQueriesPage 按页回放历史（每企业取最新一条），返回该页与总条数。
// search 非空时按企业名 / 规范名 / 域名数组模糊匹配。
func (d *DB) ListICPQueriesPage(page, pageSize int, result, search string) ([]ICPQueryRecord, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	where := icpResultWhere(result)
	var args []any
	if s := strings.TrimSpace(search); s != "" {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		args = append(args, "%"+s+"%")
		// company / query_name 直接 ILIKE；domains 是数组，用 EXISTS unnest
		where += fmt.Sprintf("(company ILIKE $%d OR query_name ILIKE $%d OR EXISTS (SELECT 1 FROM unnest(domains) d WHERE d ILIKE $%d))",
			len(args), len(args), len(args))
	}
	// COUNT 复用同一 WHERE 与参数
	countQ := "SELECT COUNT(*) FROM (" + icpQueryBase + where + ") t"
	var total int
	if err := d.QueryRow(countQ, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// 分页查询追加 LIMIT/OFFSET 参数
	args = append(args, pageSize, (page-1)*pageSize)
	limitIdx := strconv.Itoa(len(args) - 1)
	offsetIdx := strconv.Itoa(len(args))
	rows, err := d.Query(icpQueryBase+where+" ORDER BY created_at DESC LIMIT $"+limitIdx+" OFFSET $"+offsetIdx, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanICPQueries(rows)
	return out, total, err
}

// ListICPQueriesAll 导出用：不分页，返回筛选后的全部记录（每企业最新一条）。
// result 口径同 icpResultWhere；search 非空时按企业名/规范名/域名模糊匹配。
func (d *DB) ListICPQueriesAll(result, search string, limit int) ([]ICPQueryRecord, error) {
	if limit <= 0 || limit > 50000 {
		limit = 20000
	}
	where := icpResultWhere(result)
	var args []any
	if s := strings.TrimSpace(search); s != "" {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		args = append(args, "%"+s+"%")
		where += fmt.Sprintf("(company ILIKE $%d OR query_name ILIKE $%d OR EXISTS (SELECT 1 FROM unnest(domains) d WHERE d ILIKE $%d))",
			len(args), len(args), len(args))
	}
	args = append(args, limit)
	q := icpQueryBase + where + " ORDER BY created_at DESC LIMIT $" + strconv.Itoa(len(args))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanICPQueries(rows)
}

func scanICPQueries(rows *sql.Rows) ([]ICPQueryRecord, error) {
	out := make([]ICPQueryRecord, 0, 64)
	for rows.Next() {
		var (
			rec                 ICPQueryRecord
			domains             sql.NullString
			records, note, qerr sql.NullString
			total, registered   int
			noRecord            bool
			createdAt           time.Time
		)
		var taskID int64
		if err := rows.Scan(&rec.ID, &rec.Company, &rec.QueryName, &total, &noRecord, &domains,
			&registered, &records, &note, &qerr, &rec.Source, &taskID, &createdAt); err != nil {
			return nil, err
		}
		rec.TaskID = taskID
		rec.Total, rec.NoRecord, rec.Registered = total, noRecord, registered
		rec.Domains = parsePQTextArray(domains.String)
		rec.Note, rec.Error = note.String, qerr.String
		if records.String != "" {
			rec.Records = json.RawMessage(records.String)
		}
		rec.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// pqTextArray renders a Go string slice as a PostgreSQL text[] literal.
func pqTextArray(items []string) string {
	parts := make([]string, 0, len(items))
	for _, it := range items {
		parts = append(parts, `"`+strings.ReplaceAll(strings.ReplaceAll(it, `\`, `\\`), `"`, `\"`)+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// parsePQTextArray parses a PostgreSQL text[] literal back into a slice.
func parsePQTextArray(s string) []string {
	out := []string{}
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return out
	}
	body := s[1 : len(s)-1]
	if strings.TrimSpace(body) == "" {
		return out
	}
	var (
		cur    strings.Builder
		quoted bool
		esc    bool
	)
	flush := func() {
		out = append(out, cur.String())
		cur.Reset()
	}
	for _, r := range body {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			esc = true
		case r == '"':
			quoted = !quoted
		case r == ',' && !quoted:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}
