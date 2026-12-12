package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ReverseShellListenerRow 是监听器的**配置**行。
//
// 这里刻意不存连接状态（是否连上、peer、缓冲区）：连接是进程内的瞬时资源，
// 平台重启后不可能「仍然连着」，存下来只会让恢复后的状态显示误导人。
// 事件（谁连上来过）另存在 reverse_shell_events，用于事后追溯。
type ReverseShellListenerRow struct {
	ID           int64     `json:"id"`
	SessionID    *int64    `json:"session_id,omitempty"`
	BindHost     string    `json:"bind_host"`
	Port         int       `json:"port"`
	CallbackHost string    `json:"callback_host"`
	Kind         string    `json:"kind"`
	Enabled      bool      `json:"enabled"`
	Note         string    `json:"note"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

const reverseShellListenerCols = `id, session_id, bind_host, port, callback_host, kind, enabled, note, created_at, updated_at`

func scanReverseShellListener(row interface{ Scan(...any) error }) (*ReverseShellListenerRow, error) {
	var r ReverseShellListenerRow
	var sessionID sql.NullInt64
	if err := row.Scan(&r.ID, &sessionID, &r.BindHost, &r.Port, &r.CallbackHost,
		&r.Kind, &r.Enabled, &r.Note, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if sessionID.Valid {
		v := sessionID.Int64
		r.SessionID = &v
	}
	return &r, nil
}

// CreateReverseShellListener 落一条监听器配置。
//
// (bind_host, port) 上有唯一约束：同一时刻一个端口只能有一个监听器。撞了会返回
// 错误而不是静默覆盖——覆盖会让已在监听的那个监听器凭空消失。
func (d *DB) CreateReverseShellListener(sessionID *int64, bindHost string, port int, callbackHost, kind string) (*ReverseShellListenerRow, error) {
	bindHost = strings.TrimSpace(bindHost)
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	if port <= 0 || port > 65535 {
		return nil, errors.New("监听端口必须在 1-65535 之间")
	}
	row := d.QueryRow(`INSERT INTO reverse_shell_listeners
		(session_id, bind_host, port, callback_host, kind)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+reverseShellListenerCols,
		sessionID, bindHost, port, strings.TrimSpace(callbackHost), strings.TrimSpace(kind))
	return scanReverseShellListener(row)
}

// GetReverseShellListener 按 ID 取一行。
func (d *DB) GetReverseShellListener(id int64) (*ReverseShellListenerRow, error) {
	r, err := scanReverseShellListener(d.QueryRow(
		`SELECT `+reverseShellListenerCols+` FROM reverse_shell_listeners WHERE id=$1`, id))
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return r, nil
}

// ListReverseShellListeners 列出所有配置，enabled 优先、再按创建时间倒序。
func (d *DB) ListReverseShellListeners() ([]*ReverseShellListenerRow, error) {
	rows, err := d.Query(`SELECT ` + reverseShellListenerCols +
		` FROM reverse_shell_listeners ORDER BY enabled DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReverseShellListenerRow{}
	for rows.Next() {
		r, err := scanReverseShellListener(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListEnabledReverseShellListeners 只列需要恢复的（enabled=true）。
func (d *DB) ListEnabledReverseShellListeners() ([]*ReverseShellListenerRow, error) {
	rows, err := d.Query(`SELECT ` + reverseShellListenerCols +
		` FROM reverse_shell_listeners WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReverseShellListenerRow{}
	for rows.Next() {
		r, err := scanReverseShellListener(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DisableReverseShellListener 把监听器置为停用并记下原因。
//
// 启动恢复时 bind 失败（端口被别的进程占了）就走这里：不置停用的话，每次重启
// 都会重复失败，界面上还一直显示「在监听」。
func (d *DB) DisableReverseShellListener(id int64, note string) error {
	_, err := d.Exec(`UPDATE reverse_shell_listeners
		SET enabled=false, note=$2, updated_at=now() WHERE id=$1`, id, strings.TrimSpace(note))
	return err
}

// DeleteReverseShellListener 删除配置（事件表 ON DELETE CASCADE 连带清理）。
func (d *DB) DeleteReverseShellListener(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM reverse_shell_listeners WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// AddReverseShellEvent 记一条连接事件（连上/断开/恢复监听）。
func (d *DB) AddReverseShellEvent(listenerID int64, event, peer, detail string) error {
	_, err := d.Exec(`INSERT INTO reverse_shell_events (listener_id, event, peer, detail)
		VALUES ($1,$2,$3,$4)`, listenerID, strings.TrimSpace(event),
		strings.TrimSpace(peer), strings.TrimSpace(detail))
	return err
}

// ListReverseShellEvents 列出某监听器的事件，最新在前。
func (d *DB) ListReverseShellEvents(listenerID int64, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, event, peer, detail, created_at
		FROM reverse_shell_events WHERE listener_id=$1 ORDER BY id DESC LIMIT $2`, listenerID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var ev, peer, detail string
		var at time.Time
		if err := rows.Scan(&id, &ev, &peer, &detail, &at); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"id": id, "event": ev, "peer": peer, "detail": detail, "created_at": at,
		})
	}
	return out, rows.Err()
}
