package db

import (
	"strconv"
	"strings"
	"time"
)

// CVEIntel 是 NVD CVE 元数据 + 目标判定 + PoC 采集状态。
type CVEIntel struct {
	CVEID            string     `json:"cve_id"`
	CVSSScore        *float64   `json:"cvss_score"`
	Severity         string     `json:"severity"`
	Vector           string     `json:"vector"`
	AttackVector     string     `json:"attack_vector"`
	AttackComplexity string     `json:"attack_complexity"`
	AuthRequired     string     `json:"auth_required"`
	Description      string     `json:"description"`
	Refs             []string   `json:"refs"`
	PublishedAt      *time.Time `json:"published_at"`
	IsTarget         bool       `json:"is_target"`
	Priority         int        `json:"priority"`
	PoCStatus        string     `json:"poc_status"`
	PoCCount         int        `json:"poc_count"`
	LastCheckedAt    *time.Time `json:"last_checked_at"`
}

// cvePoCRecheckCoolDown 是「查过但没找到 PoC」的 CVE 多久后允许重新进采集队列。
// 没有冷却期时，采集器按固定优先级排序会永远只跑最前面那一批（处理完又被标回 none），
// 后面几万个目标永远轮不到；冷却期 + 最久未检查优先，才能让队列持续向前推进。
const cvePoCRecheckCoolDown = 30 * 24 * time.Hour

type CVEIntelFilter struct {
	Query       string
	OnlyTarget  bool
	OnlyMissing bool // 纯 poc_status='none'（列表展示用，不跳过冷却）
	OnlyStale   bool // 采集用：none 且（从未检查 或 超过冷却期），按最久未检查优先
	Page        int
	Size        int
}

const cveIntelCols = `cve_id, cvss_score, severity, vector, attack_vector, attack_complexity,
	auth_required, description, refs::text, published_at, is_target, priority, poc_status,
	poc_count, last_checked_at`

func scanCVEIntel(row interface{ Scan(...any) error }) (CVEIntel, error) {
	var it CVEIntel
	var refs string
	var score *float64
	err := row.Scan(&it.CVEID, &score, &it.Severity, &it.Vector, &it.AttackVector,
		&it.AttackComplexity, &it.AuthRequired, &it.Description, &refs, &it.PublishedAt,
		&it.IsTarget, &it.Priority, &it.PoCStatus, &it.PoCCount, &it.LastCheckedAt)
	if err != nil {
		return it, err
	}
	it.CVSSScore = score
	it.Refs = decodeStringList(refs)
	return it, nil
}

// UpsertCVEIntel 幂等写入 CVE 元数据；已存在时只更新评分/描述/目标判定，不覆盖 PoC 状态。
func (d *DB) UpsertCVEIntel(it *CVEIntel) (bool, error) {
	refs := encodeStringList(it.Refs)
	row := d.QueryRow(`
INSERT INTO cve_intel(cve_id, cvss_score, severity, vector, attack_vector, attack_complexity,
                      auth_required, description, refs, published_at, is_target, priority)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12)
ON CONFLICT (cve_id) DO UPDATE SET
    cvss_score        = COALESCE(EXCLUDED.cvss_score, cve_intel.cvss_score),
    severity          = COALESCE(NULLIF(EXCLUDED.severity,''), cve_intel.severity),
    vector            = COALESCE(NULLIF(EXCLUDED.vector,''), cve_intel.vector),
    attack_vector     = COALESCE(NULLIF(EXCLUDED.attack_vector,''), cve_intel.attack_vector),
    attack_complexity = COALESCE(NULLIF(EXCLUDED.attack_complexity,''), cve_intel.attack_complexity),
    auth_required     = COALESCE(NULLIF(EXCLUDED.auth_required,''), cve_intel.auth_required),
    description       = COALESCE(NULLIF(EXCLUDED.description,''), cve_intel.description),
    refs              = CASE WHEN jsonb_array_length(EXCLUDED.refs) > 0 THEN EXCLUDED.refs ELSE cve_intel.refs END,
    published_at      = COALESCE(EXCLUDED.published_at, cve_intel.published_at),
    is_target         = EXCLUDED.is_target,
    priority          = EXCLUDED.priority,
    updated_at        = now()
RETURNING (xmax = 0) AS created`,
		it.CVEID, it.CVSSScore, it.Severity, it.Vector, it.AttackVector, it.AttackComplexity,
		it.AuthRequired, it.Description, refs, it.PublishedAt, it.IsTarget, it.Priority)
	var created bool
	if err := row.Scan(&created); err != nil {
		return false, err
	}
	return created, nil
}

func (d *DB) ListCVEIntel(f CVEIntelFilter) ([]CVEIntel, int, error) {
	where := []string{}
	args := []any{}
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		where = append(where, `(lower(cve_id) LIKE $`+itoaInt(len(args))+` OR lower(description) LIKE $`+itoaInt(len(args))+`)`)
	}
	if f.OnlyTarget {
		where = append(where, `is_target = true`)
	}
	if f.OnlyStale {
		// 只选「从未检查」或「超过冷却期」的 none：已检查过的在冷却期内不再入选，
		// 配合下面的 last_checked_at 升序，采集队列才会持续向后推进而不是空转。
		secs := int(cvePoCRecheckCoolDown / time.Second)
		where = append(where, `(poc_status = 'none' AND (last_checked_at IS NULL OR last_checked_at < now() - ($`+
			itoaInt(len(args)+1)+`::int * interval '1 second')))`)
		args = append(args, secs)
	} else if f.OnlyMissing {
		where = append(where, `poc_status = 'none'`)
	}
	cond := ""
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM cve_intel`+cond, args...).Scan(&total); err != nil {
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
	order := ` ORDER BY priority DESC, published_at DESC NULLS LAST`
	if f.OnlyStale {
		order = ` ORDER BY last_checked_at ASC NULLS FIRST, priority DESC, published_at DESC NULLS LAST`
	}
	rows, err := d.Query(`SELECT `+cveIntelCols+` FROM cve_intel`+cond+order+
		` LIMIT $`+itoaInt(len(args)+1)+
		` OFFSET $`+itoaInt(len(args)+2), append(args, size, page*size)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []CVEIntel{}
	for rows.Next() {
		it, err := scanCVEIntel(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, it)
	}
	return out, total, rows.Err()
}

// MarkCVEPoC 回写采集结果（none / found / imported）。
func (d *DB) MarkCVEPoC(cveID, status string, count int) error {
	_, err := d.Exec(`UPDATE cve_intel
		SET poc_status = $2, poc_count = $3, last_checked_at = now(), updated_at = now()
		WHERE cve_id = $1`, cveID, status, count)
	return err
}

// MarkCVEPoCChecked 只记录「这一轮查过」，不改 poc_status。
// 搜索/下载失败（限流、DNS、超时）时用它：既推进采集队列（last_checked_at 不再为 NULL，
// 下一轮会被冷却期排除），又不把「没查成」误写成「确认没有 PoC」。30 天后自动重试。
func (d *DB) MarkCVEPoCChecked(cveID string) error {
	_, err := d.Exec(`UPDATE cve_intel
		SET last_checked_at = now(), updated_at = now()
		WHERE cve_id = $1`, cveID)
	return err
}

type CVEPoCStats struct {
	Total       int            `json:"total"`
	Targets     int            `json:"targets"`
	WithPoC     int            `json:"with_poc"`
	MissingPoC  int            `json:"missing_poc"`
	BySeverity  map[string]int `json:"by_severity"`
	ByPoCStatus map[string]int `json:"by_poc_status"`
}

func (d *DB) CVEIntelStats() (CVEPoCStats, error) {
	out := CVEPoCStats{BySeverity: map[string]int{}, ByPoCStatus: map[string]int{}}
	if err := d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE is_target),
		count(*) FILTER (WHERE is_target AND poc_status <> 'none'),
		count(*) FILTER (WHERE is_target AND poc_status = 'none') FROM cve_intel`).
		Scan(&out.Total, &out.Targets, &out.WithPoC, &out.MissingPoC); err != nil {
		return out, err
	}
	rows, err := d.Query(`SELECT severity, count(*) FROM cve_intel WHERE is_target GROUP BY 1`)
	if err == nil {
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				out.BySeverity[k] = n
			}
		}
		_ = rows.Close()
	}
	rows2, err := d.Query(`SELECT poc_status, count(*) FROM cve_intel WHERE is_target GROUP BY 1`)
	if err == nil {
		for rows2.Next() {
			var k string
			var n int
			if rows2.Scan(&k, &n) == nil {
				out.ByPoCStatus[k] = n
			}
		}
		_ = rows2.Close()
	}
	return out, nil
}

type CVEPoCRun struct {
	ID         int64      `json:"id"`
	Kind       string     `json:"kind"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Fetched    int        `json:"fetched"`
	Created    int        `json:"created"`
	Updated    int        `json:"updated"`
	Skipped    int        `json:"skipped"`
	Error      string     `json:"error"`
}

func (d *DB) StartCVEPoCRun(kind string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO cve_poc_runs(kind) VALUES ($1) RETURNING id`, kind).Scan(&id)
	return id, err
}

func (d *DB) FinishCVEPoCRun(id int64, fetched, created, updated, skipped int, errMsg string) error {
	_, err := d.Exec(`UPDATE cve_poc_runs
		SET finished_at = now(), fetched=$2, created=$3, updated=$4, skipped=$5, error=$6
		WHERE id=$1`, id, fetched, created, updated, skipped, errMsg)
	return err
}

func (d *DB) ListCVEPoCRuns(limit int) ([]CVEPoCRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := d.Query(`SELECT id, kind, started_at, finished_at, fetched, created, updated, skipped, error
		FROM cve_poc_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVEPoCRun{}
	for rows.Next() {
		var r CVEPoCRun
		if err := rows.Scan(&r.ID, &r.Kind, &r.StartedAt, &r.FinishedAt, &r.Fetched, &r.Created,
			&r.Updated, &r.Skipped, &r.Error); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func itoaInt(n int) string { return strconv.Itoa(n) }
