package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// C2 agent status.
const (
	C2AgentIdle    = "idle"
	C2AgentActive  = "active"
	C2AgentOffline = "offline"
	C2AgentPaused  = "paused"
)

// C2 task status.
const (
	C2TaskPending  = "pending"
	C2TaskRunning  = "running"
	C2TaskDone     = "done"
	C2TaskFailed   = "failed"
	C2TaskCanceled = "canceled"
)

// C2Agent 是一个被纳入 C2 编排的 webshell。
type C2Agent struct {
	ID            int64      `json:"id"`
	WebshellID    int64      `json:"webshell_id"`
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	SleepSeconds  int        `json:"sleep_seconds"`
	JitterPercent int        `json:"jitter_percent"`
	LastSeen      *time.Time `json:"last_seen,omitempty"`
	LastLatencyMS int        `json:"last_latency_ms"`
	LastError     string     `json:"last_error"`
	FailedBeats   int        `json:"failed_beats"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	// WebshellURL / WebshellName 是列表展示要用的关联字段。
	WebshellURL  string `json:"webshell_url,omitempty"`
	WebshellName string `json:"webshell_name,omitempty"`
}

// C2AgentInput 是注册/更新 agent 的入参。
type C2AgentInput struct {
	WebshellID    int64
	Name          string
	SleepSeconds  int
	JitterPercent int
	Status        string
}

// C2Task 是一条待下发/已执行的任务。
type C2Task struct {
	ID         int64      `json:"id"`
	AgentID    int64      `json:"agent_id"`
	Command    string     `json:"command"`
	Status     string     `json:"status"`
	Output     string     `json:"output"`
	ExitCode   int        `json:"exit_code"`
	Error      string     `json:"error"`
	DurationMS int        `json:"duration_ms"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

const c2AgentCols = `id, webshell_id, name, status, sleep_seconds, jitter_percent,
	last_seen, last_latency_ms, last_error, failed_beats, created_at, updated_at`

const c2TaskCols = `id, agent_id, command, status, output, exit_code, error,
	duration_ms, created_at, started_at, finished_at`

func scanC2Agent(row interface{ Scan(...any) error }) (*C2Agent, error) {
	var a C2Agent
	var lastSeen sql.NullTime
	if err := row.Scan(&a.ID, &a.WebshellID, &a.Name, &a.Status, &a.SleepSeconds,
		&a.JitterPercent, &lastSeen, &a.LastLatencyMS, &a.LastError, &a.FailedBeats,
		&a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	if lastSeen.Valid {
		t := lastSeen.Time
		a.LastSeen = &t
	}
	return &a, nil
}

func scanC2Task(row interface{ Scan(...any) error }) (*C2Task, error) {
	var t C2Task
	var started, finished sql.NullTime
	if err := row.Scan(&t.ID, &t.AgentID, &t.Command, &t.Status, &t.Output,
		&t.ExitCode, &t.Error, &t.DurationMS, &t.CreatedAt, &started, &finished); err != nil {
		return nil, err
	}
	if started.Valid {
		v := started.Time
		t.StartedAt = &v
	}
	if finished.Valid {
		v := finished.Time
		t.FinishedAt = &v
	}
	return &t, nil
}

// normalizeC2Sleep 把心跳间隔夹到合理范围。下限 5 秒：再短就是打目标，
// 既触发流量风控又没有任何调度收益；上限 24 小时：超过就失去编排意义。
func normalizeC2Sleep(sec int) int {
	if sec <= 0 {
		return 60
	}
	if sec < 5 {
		return 5
	}
	if sec > 86400 {
		return 86400
	}
	return sec
}

// normalizeC2Jitter 把抖动比例夹到 0-90%。抖动是「让心跳时刻不可预测」，
// 100% 等于完全随机、间隔可能趋近 0，没有意义。
func normalizeC2Jitter(pct int) int {
	if pct < 0 {
		return 0
	}
	if pct > 90 {
		return 90
	}
	return pct
}

// CreateC2Agent 把一个 webshell 注册成 agent。同一个 webshell 重复注册是幂等的：
// 返回已有记录并**更新调用方明确传入的配置**，第二个返回值 created 告诉调用方
// 这次是新建还是复用。
//
// 为什么要更新配置而不是原样返回：一个 webshell 只能有一个 agent（表上有 UNIQUE
// 约束，两把密钥抢同一个壳只会互相踢掉），但调用方 POST 时传的 name/sleep/jitter
// 是明确意图。早期实现直接返回旧记录，配置被静默忽略——2026-12-12 全流程回归里，
// 对已存在的 agent POST 新名字，列表里查不到新名字、后续按名字取 agent 拿到空，
// 一路表现为 404 空响应，很难定位。
//
// created=false 时调用方应当知道「这不是新建」，避免重复计数或误以为配置生效。
func (d *DB) CreateC2Agent(in C2AgentInput) (*C2Agent, bool, error) {
	if in.WebshellID <= 0 {
		return nil, false, errors.New("webshell_id 必填")
	}
	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = C2AgentIdle
	}
	if existing, err := d.GetC2AgentByWebshell(in.WebshellID); err == nil && existing != nil {
		// 只覆盖调用方真正传了的字段：留空表示「保持原样」，
		// 否则一个只想改 sleep 的请求会把 name 清空。
		name := strings.TrimSpace(in.Name)
		if name == "" {
			name = existing.Name
		}
		sleep := existing.SleepSeconds
		if in.SleepSeconds > 0 {
			sleep = normalizeC2Sleep(in.SleepSeconds)
		}
		jitter := existing.JitterPercent
		if in.JitterPercent > 0 {
			jitter = normalizeC2Jitter(in.JitterPercent)
		}
		row := d.QueryRow(`UPDATE c2_agents SET name=$2, sleep_seconds=$3, jitter_percent=$4, updated_at=now()
			WHERE id=$1 RETURNING `+c2AgentCols, existing.ID, name, sleep, jitter)
		updated, err := scanC2Agent(row)
		if err != nil {
			return nil, false, err
		}
		return updated, false, nil
	}
	row := d.QueryRow(`INSERT INTO c2_agents (webshell_id, name, status, sleep_seconds, jitter_percent)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+c2AgentCols,
		in.WebshellID, strings.TrimSpace(in.Name), status,
		normalizeC2Sleep(in.SleepSeconds), normalizeC2Jitter(in.JitterPercent))
	agent, err := scanC2Agent(row)
	if err != nil {
		return nil, false, err
	}
	return agent, true, nil
}

func (d *DB) GetC2Agent(id int64) (*C2Agent, error) {
	a, err := scanC2Agent(d.QueryRow(`SELECT `+c2AgentCols+` FROM c2_agents WHERE id=$1`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return a, nil
}

func (d *DB) GetC2AgentByWebshell(webshellID int64) (*C2Agent, error) {
	a, err := scanC2Agent(d.QueryRow(`SELECT `+c2AgentCols+` FROM c2_agents WHERE webshell_id=$1`, webshellID))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return a, nil
}

// ListC2Agents 返回 agent 列表，附带 webshell 的 URL/名称方便展示。
func (d *DB) ListC2Agents() ([]*C2Agent, error) {
	rows, err := d.Query(`SELECT a.id, a.webshell_id, a.name, a.status, a.sleep_seconds,
		a.jitter_percent, a.last_seen, a.last_latency_ms, a.last_error, a.failed_beats,
		a.created_at, a.updated_at, COALESCE(w.url,''), COALESCE(w.name,'')
		FROM c2_agents a LEFT JOIN webshells w ON w.id = a.webshell_id
		ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*C2Agent
	for rows.Next() {
		var a C2Agent
		var lastSeen sql.NullTime
		if err := rows.Scan(&a.ID, &a.WebshellID, &a.Name, &a.Status, &a.SleepSeconds,
			&a.JitterPercent, &lastSeen, &a.LastLatencyMS, &a.LastError, &a.FailedBeats,
			&a.CreatedAt, &a.UpdatedAt, &a.WebshellURL, &a.WebshellName); err != nil {
			return nil, err
		}
		if lastSeen.Valid {
			t := lastSeen.Time
			a.LastSeen = &t
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// UpdateC2AgentConfig 改心跳节奏与状态。
func (d *DB) UpdateC2AgentConfig(id int64, sleepSeconds, jitterPercent int, status string) (*C2Agent, error) {
	cur, err := d.GetC2Agent(id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, nil
	}
	if sleepSeconds <= 0 {
		sleepSeconds = cur.SleepSeconds
	}
	if jitterPercent < 0 {
		jitterPercent = cur.JitterPercent
	}
	st := strings.TrimSpace(status)
	if st == "" {
		st = cur.Status
	}
	row := d.QueryRow(`UPDATE c2_agents
		SET sleep_seconds=$2, jitter_percent=$3, status=$4, updated_at=now()
		WHERE id=$1 RETURNING `+c2AgentCols,
		id, normalizeC2Sleep(sleepSeconds), normalizeC2Jitter(jitterPercent), st)
	return scanC2Agent(row)
}

// RecordC2Heartbeat 记录一次心跳结果。ok=false 时 failed_beats 自增，
// 连续失败由调用方判定是否置 offline。
func (d *DB) RecordC2Heartbeat(id int64, ok bool, latencyMS int, errMsg string) error {
	if ok {
		_, err := d.Exec(`UPDATE c2_agents
			SET last_seen=now(), last_latency_ms=$2, last_error='', failed_beats=0,
			    status=CASE WHEN status=$3 THEN status ELSE $4 END, updated_at=now()
			WHERE id=$1`, id, latencyMS, C2AgentPaused, C2AgentActive)
		return err
	}
	_, err := d.Exec(`UPDATE c2_agents
		SET last_error=$2, failed_beats=failed_beats+1, updated_at=now()
		WHERE id=$1`, id, truncateC2Text(errMsg, 500))
	return err
}

// MarkC2AgentOffline 连续心跳失败后置离线。
func (d *DB) MarkC2AgentOffline(id int64) error {
	_, err := d.Exec(`UPDATE c2_agents SET status=$2, updated_at=now()
		WHERE id=$1 AND status<>$3`, id, C2AgentOffline, C2AgentPaused)
	return err
}

func (d *DB) DeleteC2Agent(id int64) error {
	_, err := d.Exec(`DELETE FROM c2_agents WHERE id=$1`, id)
	return err
}

// CreateC2Task 入队一条任务。
func (d *DB) CreateC2Task(agentID int64, command string) (*C2Task, error) {
	cmd := strings.TrimSpace(command)
	if agentID <= 0 {
		return nil, errors.New("agent_id 必填")
	}
	if cmd == "" {
		return nil, errors.New("command 不能为空")
	}
	row := d.QueryRow(`INSERT INTO c2_tasks (agent_id, command, status)
		VALUES ($1,$2,$3) RETURNING `+c2TaskCols, agentID, cmd, C2TaskPending)
	return scanC2Task(row)
}

func (d *DB) GetC2Task(id int64) (*C2Task, error) {
	t, err := scanC2Task(d.QueryRow(`SELECT `+c2TaskCols+` FROM c2_tasks WHERE id=$1`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return t, nil
}

// ListC2Tasks 按 agent 过滤（agentID<=0 表示全部），最新的在前。
func (d *DB) ListC2Tasks(agentID int64, limit int) ([]*C2Task, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var (
		rows interface {
			Next() bool
			Scan(...any) error
			Close() error
			Err() error
		}
		err error
	)
	if agentID > 0 {
		rows, err = d.Query(`SELECT `+c2TaskCols+` FROM c2_tasks
			WHERE agent_id=$1 ORDER BY id DESC LIMIT $2`, agentID, limit)
	} else {
		rows, err = d.Query(`SELECT `+c2TaskCols+` FROM c2_tasks ORDER BY id DESC LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*C2Task
	for rows.Next() {
		t, serr := scanC2Task(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ClaimC2Task 原子地取一条 pending 任务并置 running。
// 用 FOR UPDATE SKIP LOCKED：多个调度器并发时不会取到同一条。
func (d *DB) ClaimC2Task(agentID int64) (*C2Task, error) {
	t, err := scanC2Task(d.QueryRow(`UPDATE c2_tasks SET status=$2, started_at=now()
		WHERE id = (SELECT id FROM c2_tasks
		            WHERE agent_id=$1 AND status=$3
		            ORDER BY id FOR UPDATE SKIP LOCKED
		            LIMIT 1)
		RETURNING `+c2TaskCols, agentID, C2TaskRunning, C2TaskPending))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return t, nil
}

// FinishC2Task 落任务结果。
func (d *DB) FinishC2Task(id int64, status, output string, exitCode, durationMS int, errMsg string) (*C2Task, error) {
	if status != C2TaskDone && status != C2TaskFailed && status != C2TaskCanceled {
		return nil, errors.New("status 必须是 done/failed/canceled")
	}
	row := d.QueryRow(`UPDATE c2_tasks
		SET status=$2, output=$3, exit_code=$4, duration_ms=$5, error=$6, finished_at=now()
		WHERE id=$1 RETURNING `+c2TaskCols,
		id, status, truncateC2Text(output, 1<<20), exitCode, durationMS, truncateC2Text(errMsg, 2000))
	return scanC2Task(row)
}

// CancelC2Task 取消一条还没开始的任务。已经 running 的任务不归它管——
// 正在目标上执行的命令取消不掉，只能等它跑完。
func (d *DB) CancelC2Task(id int64) (*C2Task, error) {
	row := d.QueryRow(`UPDATE c2_tasks SET status=$2, finished_at=now()
		WHERE id=$1 AND status=$3 RETURNING `+c2TaskCols, id, C2TaskCanceled, C2TaskPending)
	t, err := scanC2Task(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return t, nil
}

// CountC2PendingTasks 统计某 agent 还有多少待执行任务。
func (d *DB) CountC2PendingTasks(agentID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM c2_tasks WHERE agent_id=$1 AND status=$2`,
		agentID, C2TaskPending).Scan(&n)
	return n, err
}

func truncateC2Text(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max]
}
