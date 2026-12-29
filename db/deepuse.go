package db

import (
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DeepTask kinds.
const (
	DeepTaskVerify         = "verify"
	DeepTaskExploit        = "exploit"
	DeepTaskWAFBypass      = "waf_bypass"
	DeepTaskWebshellInject = "webshell_inject"
	// DeepTaskSQLiProbe and DeepTaskXSSProbe hand the injection point to a
	// dedicated verifier (sqlmap / dalfox) instead of trusting a POC template.
	DeepTaskSQLiProbe = "sqli_probe"
	DeepTaskXSSProbe  = "xss_probe"
	// DeepTaskLogicProbe 是逻辑漏洞专项探测：未授权访问/水平越权/垂直越权/认证绕过/
	// 未授权上传，确定性只读判定，内置高危写动作拦截，仅证明存在性。
	DeepTaskLogicProbe = "logic_probe"
	// DeepTaskRCE 是 RCE 验证阶梯任务：回连证明 → 无害命令 → 读文件 → 写文件逐级授权，
	// 跳级必须人工审批。阶梯参数（rce_level / rce_achieved / rce_* 开关）在入队前由
	// guard.RCEGate 代码闸门裁决，模型提示词自律不替代闸门。
	DeepTaskRCE = "rce_verify"
)

// ErrDeepTaskNotFound is returned when a deep task id does not exist.
var ErrDeepTaskNotFound = errors.New("深度利用任务不存在")

// DeepTask is one queued deep-exploitation run.
type DeepTask struct {
	ID         int64          `json:"id"`
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	Target     string         `json:"target"`
	Params     map[string]any `json:"params"`
	ScanTaskID *int64         `json:"scan_task_id,omitempty"`
	AutoRun    bool           `json:"auto_run"`
	Status     string         `json:"status"`
	Stage      string         `json:"stage"`
	Progress   map[string]any `json:"progress"`
	Summary    map[string]any `json:"summary"`
	Log        string         `json:"log,omitempty"`
	Error      string         `json:"error,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
}

// DeepTaskInput is the create payload for a deep task.
type DeepTaskInput struct {
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	Target     string         `json:"target"`
	Params     map[string]any `json:"params"`
	ScanTaskID *int64         `json:"scan_task_id,omitempty"`
	AutoRun    bool           `json:"auto_run"`
}

const deepTaskCols = `id, name, kind, target, params::text, scan_task_id, auto_run, status, stage,
       progress::text, summary::text, log, error,
       created_at, started_at, finished_at`

func deepOneTask(row interface{ Scan(...any) error }) (*DeepTask, error) {
	var t DeepTask
	var paramsRaw, progressRaw, summaryRaw string
	if err := row.Scan(&t.ID, &t.Name, &t.Kind, &t.Target, &paramsRaw, &t.ScanTaskID, &t.AutoRun,
		&t.Status, &t.Stage,
		&progressRaw, &summaryRaw, &t.Log, &t.Error,
		&t.CreatedAt, &t.StartedAt, &t.FinishedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(paramsRaw), &t.Params)
	_ = json.Unmarshal([]byte(progressRaw), &t.Progress)
	_ = json.Unmarshal([]byte(summaryRaw), &t.Summary)
	if t.Params == nil {
		t.Params = map[string]any{}
	}
	if t.Progress == nil {
		t.Progress = map[string]any{}
	}
	if t.Summary == nil {
		t.Summary = map[string]any{}
	}
	return &t, nil
}

// CreateDeepTask inserts a queued deep task.
func (d *DB) CreateDeepTask(in DeepTaskInput) (*DeepTask, error) {
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	switch kind {
	case DeepTaskVerify, DeepTaskExploit, DeepTaskWAFBypass, DeepTaskWebshellInject,
		DeepTaskSQLiProbe, DeepTaskXSSProbe, DeepTaskLogicProbe, DeepTaskRCE:
	default:
		kind = DeepTaskVerify
	}
	if in.Params == nil {
		in.Params = map[string]any{}
	}
	row := d.QueryRow(`
INSERT INTO deep_tasks(name, kind, target, params, scan_task_id, auto_run)
VALUES ($1, $2, $3, $4::jsonb, $5, $6)
RETURNING `+deepTaskCols,
		strings.TrimSpace(in.Name), kind, strings.TrimSpace(in.Target), jsonObject(in.Params),
		in.ScanTaskID, in.AutoRun)
	return deepOneTask(row)
}

// ListDeepTasksByScan returns every deep task spawned by one scan, oldest first.
func (d *DB) ListDeepTasksByScan(scanTaskID int64) ([]*DeepTask, error) {
	// Auto tasks belong to one scan run: a rerun resets started_at, so older
	// tasks from a previous run are excluded while their evidence stays.
	rows, err := d.Query(`SELECT `+deepTaskCols+` FROM deep_tasks
		WHERE scan_task_id=$1
		  AND created_at >= COALESCE((SELECT started_at FROM scan_tasks WHERE id=$1), now())
		ORDER BY id ASC`, scanTaskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DeepTask{}
	for rows.Next() {
		t, err := deepOneTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ScanAutoStats aggregates the deep tasks one scan spawned in its current run.
// A rerun resets started_at, so tasks from an earlier run are excluded exactly
// like ListDeepTasksByScan.
type ScanAutoStats struct {
	Tasks     int `json:"tasks"`
	Done      int `json:"done"`
	Running   int `json:"running"`
	Failed    int `json:"failed"` // failed + canceled
	Records   int `json:"records"`
	Confirmed int `json:"confirmed"`
}

func (d *DB) ScanAutoStats(scanTaskID int64) (ScanAutoStats, error) {
	var st ScanAutoStats
	err := d.QueryRow(`
WITH dt AS (
    SELECT id, status FROM deep_tasks
    WHERE scan_task_id=$1
      AND created_at >= COALESCE((SELECT started_at FROM scan_tasks WHERE id=$1), now())
), rec AS (
    SELECT r.verdict FROM exploit_records r JOIN dt ON dt.id=r.task_id
)
SELECT (SELECT count(*) FROM dt),
       (SELECT count(*) FROM dt WHERE status='done'),
       (SELECT count(*) FROM dt WHERE status='running'),
       (SELECT count(*) FROM dt WHERE status IN ('failed','canceled')),
       (SELECT count(*) FROM rec),
       (SELECT count(*) FROM rec WHERE verdict='confirmed')`, scanTaskID).
		Scan(&st.Tasks, &st.Done, &st.Running, &st.Failed, &st.Records, &st.Confirmed)
	return st, err
}

// ListDeepTasks returns newest-first deep tasks, optionally filtered by kind.
func (d *DB) ListDeepTasks(kind string, limit, offset int) ([]*DeepTask, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	where := ""
	args := []any{}
	if k := strings.TrimSpace(kind); k != "" {
		where = " WHERE kind=$1"
		args = append(args, k)
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM deep_tasks`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	listArgs := append([]any{}, args...)
	limitIdx, offsetIdx := len(args)+1, len(args)+2
	listArgs = append(listArgs, limit, offset)
	rows, err := d.Query(`SELECT `+deepTaskCols+` FROM deep_tasks`+where+
		fmt.Sprintf(` ORDER BY id DESC LIMIT $%d OFFSET $%d`, limitIdx, offsetIdx), listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*DeepTask{}
	for rows.Next() {
		t, err := deepOneTask(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// GetDeepTask returns one deep task.
func (d *DB) GetDeepTask(id int64) (*DeepTask, error) {
	t, err := deepOneTask(d.QueryRow(`SELECT `+deepTaskCols+` FROM deep_tasks WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeepTaskNotFound
	}
	return t, err
}

// QueuedDeepProxies 按 FIFO 列出排队的深挖任务与它们各自的出站代理（存在 params 里）。
// 深挖任务（sqlmap/dalfox）与漏扫共用一条隧道时，两者会互相把对方挤成超时，
// 所以并发预算必须同时看得见这两类任务。
func (d *DB) QueuedDeepProxies(limit int) ([]QueuedProxyTask, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	// 优先级队列：核验类（exploit=LLM 核验 POC 命中、waf_bypass=高危路径验证）排在
	// 基线探测（sqli_probe/xss_probe）前面——critical/high 命中的核验不该
	// 排在几十个基线探测后面慢慢等。
	rows, err := d.Query(`SELECT id, COALESCE(params->>'proxy','') FROM deep_tasks WHERE status='queued' ORDER BY CASE WHEN kind IN ('exploit','waf_bypass') THEN 0 ELSE 1 END, id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []QueuedProxyTask{}
	for rows.Next() {
		var q QueuedProxyTask
		if err := rows.Scan(&q.ID, &q.Proxy); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// SetDeepTaskQueueNote 写明深挖任务为什么还在排队；认领时 progress 会整体重置。
func (d *DB) SetDeepTaskQueueNote(id int64, note string) error {
	_, err := d.Exec(`UPDATE deep_tasks
SET progress = CASE WHEN $2='' THEN progress - 'queue_note'
                    ELSE progress || jsonb_build_object('queue_note', $2) END
WHERE id=$1 AND status='queued'
      AND (progress->>'queue_note') IS DISTINCT FROM $2`, id, strings.TrimSpace(note))
	return err
}

// ClaimDeepTask 按 ID 认领一条排队任务。False 表示已被别的执行者抢走或状态已变，
// 调用方要放弃这一格名额去看下一个候选。
func (d *DB) ClaimDeepTask(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE deep_tasks
SET status='running', stage='start', started_at=now(), finished_at=NULL, error='', progress='{}'::jsonb
WHERE id=$1 AND status='queued'`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// 排队深挖任务的认领只有一条路：QueuedDeepProxies 按 FIFO 取候选 + ClaimDeepTask 按 ID
// 抢占。跳过隧道并发预算的「直接认领最老的排队任务」已经被删掉——留一条近路，预算就会
// 在某个不明显的时刻被绕过。
// UpdateDeepTaskProgress persists the current stage/counters and appends a log line.
func (d *DB) UpdateDeepTaskProgress(id int64, stage string, progress map[string]any, logLine string) error {
	line := strings.TrimSpace(logLine)
	appendLine := ""
	if line != "" {
		appendLine = line + "\n"
	}
	_, err := d.Exec(`UPDATE deep_tasks
SET stage=$2, progress=$3::jsonb,
    log=CASE WHEN $4='' THEN log ELSE left(log || $4, 131072) END
WHERE id=$1`, id, stage, jsonObject(progress), appendLine)
	return err
}

// RequeueDeepTask 把 running 状态的 deep task 放回 queued（池满时放回）。
func (d *DB) RequeueDeepTask(id int64) error {
	_, err := d.Exec(`UPDATE deep_tasks SET status='queued', stage='queued' WHERE id=$1 AND status='running'`, id)
	return err
}

// FinishDeepTask writes a terminal state only while the task is still running.
func (d *DB) FinishDeepTask(id int64, status, stage, errMsg string, summary map[string]any) error {
	_, err := d.Exec(`UPDATE deep_tasks
SET status=$2, stage=$3, error=$4, summary=$5::jsonb, finished_at=now()
WHERE id=$1 AND status='running'`, id, status, stage, errMsg, jsonObject(summary))
	return err
}

// CancelDeepTask marks a queued/running deep task canceled.
func (d *DB) CancelDeepTask(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE deep_tasks
SET status='canceled', stage='canceled', error='已手动停止', finished_at=now()
WHERE id=$1 AND status IN ('queued','running')`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// PauseDeepTask 把排队/运行中的深度利用任务标记为已暂停。
// 运行中的执行器由调用方另行取消 context；FinishDeepTask 有 status='running' 守卫，
// 执行器收尾时不会把暂停覆盖掉。
func (d *DB) PauseDeepTask(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE deep_tasks
SET status='paused', stage='paused'
WHERE id=$1 AND status IN ('queued','running')`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ResumeDeepTask 把暂停的深度利用任务放回队列。
func (d *DB) ResumeDeepTask(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE deep_tasks
SET status='queued', stage='queued', error='', finished_at=NULL
WHERE id=$1 AND status='paused'`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RecoverInterruptedDeepTasks fails deep tasks left running by a process restart.
func (d *DB) RecoverInterruptedDeepTasks() (int64, error) {
	res, err := d.Exec(`UPDATE deep_tasks
SET status='failed', stage='failed', error='服务重启，任务中断', finished_at=now()
WHERE status='running'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteDeepTask removes a finished deep task and its records.
func (d *DB) DeleteDeepTask(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM deep_tasks WHERE id=$1 AND status IN ('done','failed','canceled')`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ExploitRecord is one verification or exploitation outcome.
type ExploitRecord struct {
	ID         int64     `json:"id"`
	TaskID     int64     `json:"task_id"`
	Mode       string    `json:"mode"`
	TemplateID string    `json:"template_id"`
	Name       string    `json:"name"`
	Severity   string    `json:"severity"`
	Target     string    `json:"target"`
	Verdict    string    `json:"verdict"`
	StatusCode *int      `json:"status_code,omitempty"`
	Request    string    `json:"request"`
	Response   string    `json:"response"`
	Extracted  []string  `json:"extracted"`
	Curl       string    `json:"curl_command"`
	Evidence   string    `json:"evidence"`
	ElapsedMs  int       `json:"elapsed_ms"`
	CreatedAt  time.Time `json:"created_at"`
}

// AddExploitRecord stores one verification/exploitation outcome.
func (d *DB) AddExploitRecord(rec ExploitRecord) (int64, error) {
	if rec.Extracted == nil {
		rec.Extracted = []string{}
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO exploit_records(task_id, mode, template_id, name, severity, target, verdict,
                            status_code, request, response, extracted, curl_command, evidence, elapsed_ms)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14)
RETURNING id`,
		rec.TaskID, rec.Mode, rec.TemplateID, rec.Name, rec.Severity, rec.Target, rec.Verdict,
		rec.StatusCode, rec.Request, rec.Response, jsonStringArray(rec.Extracted),
		rec.Curl, rec.Evidence, rec.ElapsedMs).Scan(&id)
	return id, err
}

// ListExploitRecords returns the records of one deep task.
func (d *DB) ListExploitRecords(taskID int64) ([]*ExploitRecord, error) {
	rows, err := d.Query(`
SELECT id, task_id, mode, template_id, name, severity, target, verdict, status_code,
       request, response, extracted::text, curl_command, evidence, elapsed_ms, created_at
FROM exploit_records WHERE task_id=$1 ORDER BY id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ExploitRecord{}
	for rows.Next() {
		var r ExploitRecord
		var extractedRaw string
		if err := rows.Scan(&r.ID, &r.TaskID, &r.Mode, &r.TemplateID, &r.Name, &r.Severity, &r.Target,
			&r.Verdict, &r.StatusCode, &r.Request, &r.Response, &extractedRaw, &r.Curl, &r.Evidence,
			&r.ElapsedMs, &r.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(extractedRaw), &r.Extracted)
		if r.Extracted == nil {
			r.Extracted = []string{}
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// WAFBypassResult is one bypass attempt against a protected endpoint. The
// attempt/stop_reason/block_feature/final_verdict/baseline_blocked fields make
// the campaign quantifiable: the same POC against a WAF vs a non-WAF target
// yields a different Attempts/StopReason/FinalVerdict instead of just a list of
// per-variant verdicts.
type WAFBypassResult struct {
	ID              int64     `json:"id"`
	TaskID          int64     `json:"task_id"`
	Target          string    `json:"target"`
	WAFDetected     bool      `json:"waf_detected"`
	WAFVendor       string    `json:"waf_vendor"`
	Variant         string    `json:"variant"`
	VariantDesc     string    `json:"variant_desc"`
	Method          string    `json:"method"`
	Path            string    `json:"path"`
	StatusCode      *int      `json:"status_code,omitempty"`
	RespLength      int       `json:"resp_length"`
	Verdict         string    `json:"verdict"`
	Note            string    `json:"note"`
	Attempt         int       `json:"attempt"`
	StopReason      string    `json:"stop_reason"`
	BlockFeature    string    `json:"block_feature"`
	FinalVerdict    string    `json:"final_verdict"`
	BaselineBlocked bool      `json:"baseline_blocked"`
	CreatedAt       time.Time `json:"created_at"`
}

// AddWAFBypassResult stores one bypass attempt.
func (d *DB) AddWAFBypassResult(rec WAFBypassResult) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO waf_bypass_results(task_id, target, waf_detected, waf_vendor, variant, variant_desc,
                                method, path, status_code, resp_length, verdict, note,
                                attempt, stop_reason, block_feature, final_verdict, baseline_blocked)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
RETURNING id`,
		rec.TaskID, rec.Target, rec.WAFDetected, rec.WAFVendor, rec.Variant, rec.VariantDesc,
		rec.Method, rec.Path, rec.StatusCode, rec.RespLength, rec.Verdict, rec.Note,
		rec.Attempt, rec.StopReason, rec.BlockFeature, rec.FinalVerdict, rec.BaselineBlocked).Scan(&id)
	return id, err
}

// ListWAFBypassResults returns the bypass attempts of one deep task.
func (d *DB) ListWAFBypassResults(taskID int64) ([]*WAFBypassResult, error) {
	rows, err := d.Query(`
SELECT id, task_id, target, waf_detected, waf_vendor, variant, variant_desc, method, path,
       status_code, resp_length, verdict, note, attempt, stop_reason, block_feature,
       final_verdict, baseline_blocked, created_at
FROM waf_bypass_results WHERE task_id=$1 ORDER BY id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*WAFBypassResult{}
	for rows.Next() {
		var r WAFBypassResult
		if err := rows.Scan(&r.ID, &r.TaskID, &r.Target, &r.WAFDetected, &r.WAFVendor, &r.Variant,
			&r.VariantDesc, &r.Method, &r.Path, &r.StatusCode, &r.RespLength, &r.Verdict, &r.Note,
			&r.Attempt, &r.StopReason, &r.BlockFeature, &r.FinalVerdict, &r.BaselineBlocked,
			&r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// Webshell is one managed webshell. Password and Secret are write-only from the
// API's perspective: responses only expose has_password/has_secret so a shell
// credential never round-trips to the browser or into logs.
type Webshell struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	URL           string          `json:"url"`
	ShellType     string          `json:"shell_type"`
	Protocol      string          `json:"protocol"`
	Password      string          `json:"-"`
	HasPassword   bool            `json:"has_password"`
	Secret        string          `json:"-"`
	HasSecret     bool            `json:"has_secret"`
	Carrier       string          `json:"carrier"`
	PayloadSHA256 string          `json:"payload_sha256"`
	FamilyID      string          `json:"family_id"`
	KeyVersion    int             `json:"key_version"`
	Target        string          `json:"target"`
	Source        string          `json:"source"`
	TaskID        *int64          `json:"task_id,omitempty"`
	Status        string          `json:"status"`
	Note          string          `json:"note"`
	LastChecked   *time.Time      `json:"last_checked,omitempty"`
	LastOutput    string          `json:"last_output"`
	OSKind        string          `json:"os_kind"`
	PHPEnv        json.RawMessage `json:"php_env,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// WebshellInput is the create/update payload for a webshell. Secret is never
// accepted from the client; it is generated server-side and sealed at rest.
type WebshellInput struct {
	Name          string `json:"name"`
	URL           string `json:"url"`
	ShellType     string `json:"shell_type"`
	Protocol      string `json:"protocol"`
	Password      string `json:"password"`
	Secret        string `json:"-"`
	Carrier       string `json:"carrier"`
	PayloadSHA256 string `json:"payload_sha256"`
	KeyVersion    int    `json:"key_version"`
	Target        string `json:"target"`
	Source        string `json:"source"`
	TaskID        *int64 `json:"task_id"`
	Note          string `json:"note"`
}

// CreateWebshell inserts a webshell record.
func (d *DB) CreateWebshell(in WebshellInput) (*Webshell, error) {
	shellType := strings.ToLower(strings.TrimSpace(in.ShellType))
	switch shellType {
	case "php", "jsp", "aspx":
	default:
		shellType = "php"
	}
	source := strings.ToLower(strings.TrimSpace(in.Source))
	if source != "inject" && source != "php_prepend" {
		source = "manual"
	}
	protocol := strings.ToLower(strings.TrimSpace(in.Protocol))
	if protocol != "v2" {
		protocol = "legacy"
	}
	// A semi-persistent shell is always an encrypted PHP prepend payload; refuse
	// to mislabel legacy/JSP/ASPX records and fall back to manual.
	if source == "php_prepend" && (protocol != "v2" || shellType != "php") {
		source = "manual"
	}
	keyVersion := in.KeyVersion
	if keyVersion <= 0 {
		keyVersion = 1
	}
	row := d.QueryRow(`
INSERT INTO webshells(name, url, shell_type, protocol, password, secret, carrier,
    payload_sha256, key_version, target, source, task_id, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING `+webshellCols,
		strings.TrimSpace(in.Name), strings.TrimSpace(in.URL), shellType, protocol,
		in.Password, in.Secret, strings.TrimSpace(in.Carrier), strings.TrimSpace(in.PayloadSHA256),
		keyVersion, strings.TrimSpace(in.Target), source, in.TaskID, in.Note)
	return d.oneWebshell(row)
}

const webshellCols = `id, name, url, shell_type, protocol, password, secret, carrier,
	payload_sha256, family_id, key_version, target, source, task_id, status, note,
	last_checked, last_output, os_kind, php_env, created_at, updated_at`

func (d *DB) oneWebshell(row interface{ Scan(...any) error }) (*Webshell, error) {
	var w Webshell
	if err := row.Scan(&w.ID, &w.Name, &w.URL, &w.ShellType, &w.Protocol, &w.Password, &w.Secret,
		&w.Carrier, &w.PayloadSHA256, &w.FamilyID, &w.KeyVersion, &w.Target, &w.Source,
		&w.TaskID, &w.Status, &w.Note, &w.LastChecked, &w.LastOutput, &w.OSKind,
		&w.PHPEnv, &w.CreatedAt, &w.UpdatedAt); err != nil {
		return nil, err
	}
	w.HasPassword = w.Password != ""
	w.HasSecret = w.Secret != ""
	return &w, nil
}

// GetWebshell returns one webshell.
func (d *DB) GetWebshell(id int64) (*Webshell, error) {
	return d.oneWebshell(d.QueryRow(`SELECT `+webshellCols+` FROM webshells WHERE id=$1`, id))
}

// ListWebshells returns webshells newest-first, optionally filtered by target.
func (d *DB) ListWebshells(target string, limit, offset int) ([]*Webshell, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	where := ""
	args := []any{}
	if t := strings.TrimSpace(target); t != "" {
		where = " WHERE target=$3"
		args = append(args, t)
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM webshells`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := d.Query(`SELECT `+webshellCols+` FROM webshells`+where+` ORDER BY id DESC LIMIT $1 OFFSET $2`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*Webshell{}
	for rows.Next() {
		w, err := d.oneWebshell(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, w)
	}
	return out, total, rows.Err()
}

// FindWebshellByURL returns the newest record registered for exactly this land
// URL. Re-injecting onto that path replaces the file on the target, so whoever
// owns the URL has to be decided before the upload, not after: two rows for one
// path mean evacuation self-deletes a payload that no longer exists while the
// live file stays behind. sql.ErrNoRows means nothing is registered there.
func (d *DB) FindWebshellByURL(rawURL string) (*Webshell, error) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return nil, sql.ErrNoRows
	}
	return d.oneWebshell(d.QueryRow(`SELECT `+webshellCols+` FROM webshells
WHERE url=$1 ORDER BY id DESC LIMIT 1`, u))
}

// ReclaimWebshellForReinject re-points an existing record at the payload now
// occupying its URL, keeping the id so bound sessions and the resource ledger
// stay meaningful. Status goes back to unknown: the file was just replaced and
// nothing has spoken to it since.
func (d *DB) ReclaimWebshellForReinject(id int64, in WebshellInput) (*Webshell, error) {
	shellType := strings.ToLower(strings.TrimSpace(in.ShellType))
	switch shellType {
	case "php", "jsp", "aspx":
	default:
		shellType = "php"
	}
	source := strings.ToLower(strings.TrimSpace(in.Source))
	switch source {
	case "inject", "php_prepend", "manual":
	default:
		source = "manual"
	}
	protocol := strings.ToLower(strings.TrimSpace(in.Protocol))
	if protocol != "v2" {
		protocol = "legacy"
	}
	keyVersion := in.KeyVersion
	if keyVersion <= 0 {
		keyVersion = 1
	}
	return d.oneWebshell(d.QueryRow(`UPDATE webshells
SET name=$2, url=$3, shell_type=$4, protocol=$5, password=$6, secret=$7, carrier=$8,
    payload_sha256=$9, key_version=$10, target=$11, source=$12, task_id=$13, note=$14,
    status='unknown', last_output='', last_checked=NULL, os_kind='', php_env='{}'
WHERE id=$1
RETURNING `+webshellCols,
		id, strings.TrimSpace(in.Name), strings.TrimSpace(in.URL), shellType, protocol,
		in.Password, in.Secret, strings.TrimSpace(in.Carrier), strings.TrimSpace(in.PayloadSHA256),
		keyVersion, strings.TrimSpace(in.Target), source, in.TaskID, in.Note))
}

// UpdateWebshellState records the liveness check result and last output.
func (d *DB) UpdateWebshellState(id int64, status, output, note string) error {
	_, err := d.Exec(`UPDATE webshells
SET status=$2, last_output=$3, note=CASE WHEN $4='' THEN note ELSE $4 END, last_checked=now()
WHERE id=$1`, id, status, output, note)
	return err
}

// UpdateWebshellPHPEnv records the PHP runtime environment probed from a
// deployed shell. A probe failure is stored as its own JSON (probe_error)
// instead of being written as an empty object, so "we did not look" and "the
// target is clean" stay distinguishable.
func (d *DB) UpdateWebshellPHPEnv(id int64, env []byte) error {
	if len(env) == 0 {
		env = []byte(`{}`)
	}
	_, err := d.Exec(`UPDATE webshells SET php_env=$2 WHERE id=$1`, id, env)
	return err
}

// UpdateWebshellTerminal caches the probed shell family alongside the result of
// one terminal turn. Empty os_kind means "this turn did not learn one" and
// leaves the stored value alone: a probe that failed because the shell was
// briefly down must not silently rewrite a Windows target as POSIX.
//
// There is deliberately no cwd here. The directory belongs to an interactive
// context, not to the landed file: one webshell can carry any number of intranet
// sessions (intranet_sessions.webshell_id is not unique) and each already keeps
// its own cwd. A second copy on this row would be a second truth for the same
// target, and the two would disagree in silence.
func (d *DB) UpdateWebshellTerminal(id int64, osKind, status, output string) error {
	_, err := d.Exec(`UPDATE webshells
SET os_kind=CASE WHEN $2='' THEN os_kind ELSE $2 END,
    status=$3, last_output=$4, last_checked=now()
WHERE id=$1`, id, osKind, status, output)
	return err
}

// UpdateWebshell updates the editable fields of a webshell. An empty password
// keeps the stored one; protocol/secret/carrier are managed by the server.
// os_kind describes the machine behind one specific URL, so it only survives an
// edit that left both the address and the shell family alone.
func (d *DB) UpdateWebshell(id int64, in WebshellInput) error {
	shellType := strings.ToLower(strings.TrimSpace(in.ShellType))
	switch shellType {
	case "php", "jsp", "aspx":
	default:
		shellType = "php"
	}
	_, err := d.Exec(`UPDATE webshells
SET name=$2, url=$3, shell_type=$4, target=$5, note=$6,
    password=CASE WHEN $7='' THEN password ELSE $7 END,
    os_kind=CASE WHEN url=$3 AND shell_type=$4 THEN os_kind ELSE '' END
WHERE id=$1`, id, strings.TrimSpace(in.Name), strings.TrimSpace(in.URL), shellType,
		strings.TrimSpace(in.Target), in.Note, in.Password)
	return err
}

// UpdateWebshellSecret stores a new v2 secret/carrier/fingerprint after creation
// or key rotation. The caller seals the secret before handing it over.
func (d *DB) UpdateWebshellSecret(id int64, secret, carrier, payloadSHA256 string, keyVersion int) error {
	if keyVersion <= 0 {
		keyVersion = 1
	}
	_, err := d.Exec(`UPDATE webshells
SET secret=$2, carrier=$3, payload_sha256=$4, key_version=$5
WHERE id=$1`, id, secret, strings.TrimSpace(carrier), strings.TrimSpace(payloadSHA256), keyVersion)
	return err
}

// DeleteWebshell removes a webshell record.
//
// 删壳前先把它关联的内网会话标记为失效。intranet_sessions.webshell_id 是
// SET NULL：直接删壳会让会话变成「列表里还在、exec 时才发现没有壳」的僵尸，
// 报错与真实原因对不上，排障时很难联想到是删过壳。
//
// 这里选择「标记失效 + 保留记录」而不是连带删除：会话下面的事件、产物、隧道
// 都是审计证据，删掉就找不回来了。
//
// 两步必须在同一个事务里——只标记不删壳，壳还在但会话已被误关；只删壳不标记，
// 就退回成僵尸状态。
func (d *DB) DeleteWebshell(id int64) (bool, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	// 先确认壳存在，顺便取 URL 写进会话 metadata 留证。
	var wsURL, wsType string
	err = tx.QueryRow(`SELECT url, shell_type FROM webshells WHERE id=$1`, id).Scan(&wsURL, &wsType)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	if _, err := markSessionsOrphanedTx(tx, id, wsURL, wsType); err != nil {
		return false, err
	}

	res, err := tx.Exec(`DELETE FROM webshells WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// markSessionsOrphanedTx 把绑定在该壳上的活跃会话关掉，并在 metadata 里记下
// 壳的 URL 与类型——壳行本身马上就没了，不留快照就再也查不到会话当初连的是谁。
//
// 已经 closed 的会话不动：重复标记会把 note 堆满，也会覆盖掉更早的关闭原因。
func markSessionsOrphanedTx(tx *sql.Tx, wsID int64, wsURL, wsType string) (int64, error) {
	meta, err := json.Marshal(map[string]any{
		"orphaned_by_webshell_delete": true,
		"orphaned_webshell_id":        wsID,
		"orphaned_webshell_url":       wsURL,
		"orphaned_shell_type":         wsType,
	})
	if err != nil {
		return 0, err
	}
	reason := fmt.Sprintf("webshell #%d 已删除（%s），会话随之失效", wsID, wsURL)
	res, err := tx.Exec(`UPDATE intranet_sessions
SET status = $2,
    note = CASE WHEN note = '' THEN $3 ELSE note || E'\n' || $3 END,
    metadata = COALESCE(metadata, '{}'::jsonb) || $4::jsonb,
    updated_at = now()
WHERE webshell_id = $1 AND status <> $2`, wsID, IntranetSessionClosed, reason, string(meta))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// WebshellFamilyID returns the stable grouping key for a payload template at a
// given key version. It mirrors the SQL trigger webshell_family_id() exactly:
// normalize shell_type/protocol/source with lower(trim()), join with '|', append
// the key version, take md5, keep the first 16 hex chars under a "fam_" prefix.
// This is a grouping hash, not a security digest — it only answers "which shells
// were deployed from the same template/key generation so they rotate together".
func WebshellFamilyID(shellType, protocol, source string, keyVersion int) string {
	canonical := strings.ToLower(strings.TrimSpace(shellType)) + "|" +
		strings.ToLower(strings.TrimSpace(protocol)) + "|" +
		strings.ToLower(strings.TrimSpace(source)) + "|" +
		strconv.Itoa(keyVersion)
	sum := md5.Sum([]byte(canonical))
	return "fam_" + hex.EncodeToString(sum[:])[:16]
}

// ListWebshellsByFamily returns every shell in one family, newest first. Families
// group identical templates at one key version so a batch rotate/evacuate can act
// on all of them together. An empty familyID matches nothing (legacy rows that
// predate the column), never everything.
func (d *DB) ListWebshellsByFamily(familyID string) ([]*Webshell, error) {
	if strings.TrimSpace(familyID) == "" {
		return []*Webshell{}, nil
	}
	rows, err := d.Query(`SELECT `+webshellCols+` FROM webshells WHERE family_id=$1 ORDER BY id DESC`, familyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Webshell{}
	for rows.Next() {
		w, err := d.oneWebshell(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// UpdateWebshellsSecretByFamily rotates every shell in a family onto one new
// sealed v2 secret/carrier/fingerprint and bumps the key version in a single
// statement. The trigger recomputes each row's family_id from the new key version,
// so the whole family moves to its next generation atomically. Returns how many
// rows were updated — a rotate that silently hit zero rows is reported, never
// mistaken for success.
func (d *DB) UpdateWebshellsSecretByFamily(familyID, secret, carrier, payloadSHA256 string, keyVersion int) (int64, error) {
	if strings.TrimSpace(familyID) == "" {
		return 0, errors.New("族 ID 为空，拒绝批量更新")
	}
	if keyVersion <= 0 {
		keyVersion = 1
	}
	res, err := d.Exec(`UPDATE webshells
	SET secret=$2, carrier=$3, payload_sha256=$4, key_version=$5
	WHERE family_id=$1`, familyID, secret, strings.TrimSpace(carrier), strings.TrimSpace(payloadSHA256), keyVersion)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteWebshellsByFamily removes every record in a family in one statement and
// returns the count. Evacuation verifies removal on the target first; this only
// clears the ledger rows for shells already confirmed gone.
//
// 和单条删除一样要处理僵尸会话：一个族可能对应多个壳，每个壳下面都可能挂着
// 会话，批量删完不做标记就是成片的僵尸。
func (d *DB) DeleteWebshellsByFamily(familyID string) (int64, error) {
	if strings.TrimSpace(familyID) == "" {
		return 0, errors.New("族 ID 为空，拒绝批量删除")
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	// 逐个标记：markSessionsOrphanedTx 需要壳的 URL/类型写进 metadata 留证，
	// 而壳行马上要删，只能先查出来。
	rows, err := tx.Query(`SELECT id, url, shell_type FROM webshells WHERE family_id=$1`, familyID)
	if err != nil {
		return 0, err
	}
	type victim struct {
		id         int64
		url, sType string
	}
	var victims []victim
	for rows.Next() {
		var v victim
		if err := rows.Scan(&v.id, &v.url, &v.sType); err != nil {
			rows.Close()
			return 0, err
		}
		victims = append(victims, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, v := range victims {
		if _, err := markSessionsOrphanedTx(tx, v.id, v.url, v.sType); err != nil {
			return 0, err
		}
	}

	res, err := tx.Exec(`DELETE FROM webshells WHERE family_id=$1`, familyID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// JavaMemshell is one in-memory endpoint injected through a v2 webshell. The
// key is sealed at rest and never serialized to API clients.
type JavaMemshell struct {
	ID          int64      `json:"id"`
	WebshellID  *int64     `json:"webshell_id,omitempty"`
	TaskID      *int64     `json:"task_id,omitempty"`
	Type        string     `json:"type"`
	Name        string     `json:"name"`
	Path        string     `json:"path"`
	URL         string     `json:"url"`
	Port        int        `json:"port"`
	Secret      string     `json:"-"`
	HasSecret   bool       `json:"has_secret"`
	Carrier     string     `json:"carrier"`
	Target      string     `json:"target"`
	Container   string     `json:"container"`
	ServletAPI  string     `json:"servlet_api"`
	JavaVersion string     `json:"java_version"`
	Status      string     `json:"status"`
	Note        string     `json:"note"`
	LastChecked *time.Time `json:"last_checked,omitempty"`
	LastOutput  string     `json:"last_output"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// JavaMemshellInput is the server-side insert payload. Secret is sealed by the
// caller; the client never supplies it.
type JavaMemshellInput struct {
	WebshellID  *int64
	TaskID      *int64
	Type        string
	Name        string
	Path        string
	URL         string
	Port        int
	Secret      string
	Carrier     string
	Target      string
	Container   string
	ServletAPI  string
	JavaVersion string
	Status      string
	Note        string
}

const javaMemshellCols = `id, webshell_id, task_id, type, name, path, url, port, secret,
	carrier, target, container, servlet_api, java_version, status, note, last_checked,
	last_output, created_at, updated_at`

func scanJavaMemshell(row interface{ Scan(...any) error }) (*JavaMemshell, error) {
	var m JavaMemshell
	if err := row.Scan(&m.ID, &m.WebshellID, &m.TaskID, &m.Type, &m.Name, &m.Path, &m.URL,
		&m.Port, &m.Secret, &m.Carrier, &m.Target, &m.Container, &m.ServletAPI, &m.JavaVersion,
		&m.Status, &m.Note, &m.LastChecked, &m.LastOutput, &m.CreatedAt, &m.UpdatedAt); err != nil {
		return nil, err
	}
	m.HasSecret = m.Secret != ""
	return &m, nil
}

// CreateJavaMemshell inserts a memory-shell record.
func (d *DB) CreateJavaMemshell(in JavaMemshellInput) (*JavaMemshell, error) {
	status := strings.ToLower(strings.TrimSpace(in.Status))
	switch status {
	case "alive", "dead", "removed":
	default:
		status = "unknown"
	}
	if in.Port < 0 || in.Port > 65535 {
		in.Port = 0
	}
	return scanJavaMemshell(d.QueryRow(`
INSERT INTO java_memshells(webshell_id, task_id, type, name, path, url, port, secret,
    carrier, target, container, servlet_api, java_version, status, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
RETURNING `+javaMemshellCols,
		in.WebshellID, in.TaskID, strings.ToLower(strings.TrimSpace(in.Type)),
		strings.TrimSpace(in.Name), strings.TrimSpace(in.Path), strings.TrimSpace(in.URL),
		in.Port, in.Secret, strings.TrimSpace(in.Carrier), strings.TrimSpace(in.Target),
		strings.TrimSpace(in.Container), strings.TrimSpace(in.ServletAPI),
		strings.TrimSpace(in.JavaVersion), status, in.Note))
}

// GetJavaMemshell returns one memory-shell record.
func (d *DB) GetJavaMemshell(id int64) (*JavaMemshell, error) {
	return scanJavaMemshell(d.QueryRow(`SELECT `+javaMemshellCols+` FROM java_memshells WHERE id=$1`, id))
}

// JavaMemshellFilter selects memory shells for listing.
type JavaMemshellFilter struct {
	WebshellID int64
	TaskID     int64
	Status     string
	Target     string
	Limit      int
	Offset     int
}

// ListJavaMemshells returns records newest-first with optional filters.
func (d *DB) ListJavaMemshells(f JavaMemshellFilter) ([]*JavaMemshell, int, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	if f.Limit > 500 {
		f.Limit = 500
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where := []string{}
	args := []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	if f.WebshellID > 0 {
		add("webshell_id=?", f.WebshellID)
	}
	if f.TaskID > 0 {
		add("task_id=?", f.TaskID)
	}
	if s := strings.ToLower(strings.TrimSpace(f.Status)); s != "" {
		switch s {
		case "active":
			where = append(where, "status IN ('alive','unknown')")
		default:
			add("status=?", s)
		}
	}
	if t := strings.TrimSpace(f.Target); t != "" {
		add("target=?", t)
	}
	clause := ""
	if len(where) > 0 {
		clause = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM java_memshells`+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := d.Query(`SELECT `+javaMemshellCols+` FROM java_memshells`+clause+
		` ORDER BY id DESC LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*JavaMemshell{}
	for rows.Next() {
		m, err := scanJavaMemshell(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	return out, total, rows.Err()
}

// UpdateJavaMemshellState records a liveness/probe result.
func (d *DB) UpdateJavaMemshellState(id int64, status, output, note string) error {
	_, err := d.Exec(`UPDATE java_memshells
SET status=$2, last_output=$3, note=CASE WHEN $4='' THEN note ELSE $4 END,
    last_checked=now()
WHERE id=$1`, id, status, output, note)
	return err
}

// UpdateJavaMemshellProbe refreshes status plus the container signature found
// by a probe. Empty container/api values keep the previous ones.
func (d *DB) UpdateJavaMemshellProbe(id int64, status, container, servletAPI, note string) error {
	_, err := d.Exec(`UPDATE java_memshells
SET status=$2,
    container=CASE WHEN $3='' THEN container ELSE $3 END,
    servlet_api=CASE WHEN $4='' THEN servlet_api ELSE $4 END,
    note=CASE WHEN $5='' THEN note ELSE $5 END,
    last_checked=now()
WHERE id=$1`, id, status, strings.TrimSpace(container), strings.TrimSpace(servletAPI), note)
	return err
}

// CountJavaMemshellsByWebshell counts rows derived from a parent webshell.
func (d *DB) CountJavaMemshellsByWebshell(webshellID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM java_memshells WHERE webshell_id=$1`, webshellID).Scan(&n)
	return n, err
}

// ListJavaMemshellsByWebshells returns every memory shell whose parent is one
// of the given webshell ids. Used by evacuation to clean children first.
func (d *DB) ListJavaMemshellsByWebshells(webshellIDs []int64) ([]*JavaMemshell, error) {
	if len(webshellIDs) == 0 {
		return []*JavaMemshell{}, nil
	}
	placeholders := make([]string, len(webshellIDs))
	args := make([]any, len(webshellIDs))
	for i, id := range webshellIDs {
		placeholders[i] = "$" + strconv.Itoa(i+1)
		args[i] = id
	}
	rows, err := d.Query(`SELECT `+javaMemshellCols+` FROM java_memshells
WHERE webshell_id IN (`+strings.Join(placeholders, ",")+`) ORDER BY id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*JavaMemshell{}
	for rows.Next() {
		m, err := scanJavaMemshell(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteJavaMemshell removes a memory-shell record.
func (d *DB) DeleteJavaMemshell(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM java_memshells WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
