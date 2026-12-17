package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// minQueuedNano 是队列插队的时间下界（约 2001 年），足够小且不会被真实 queued_at 撞上。
const minQueuedNano = int64(980000000000000000)

// PromoteTask 把一个未开跑的任务挪到 FIFO 队首。
//
// 背景：队列纯 FIFO，此前要把一个任务提前只能 pause/resume 一大批任务，
// 代价大且有竞态（可能重复 running）。P1（2026-12-17）提供显式插队：
// 把 DB 与内存里的 queued_at 都设为「当前最小排队时间 - 1 纳秒」，
// reconcileConcurrency 的 sort 依据同一字段，因此下一次对账即按新顺序准入。
//
// 只接受 queued/paused 任务；running/终态不动，避免打断在途工作。
func (m *Manager) PromoteTask(id string) (bool, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil || n <= 0 {
		return false, fmt.Errorf("bad task id")
	}
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()

	// 目标任务状态检查：running 与终态不插队。
	var status string
	var cur sql.NullTime
	if err := m.pg.QueryRow(`SELECT status, queued_at FROM tasks WHERE id=$1 AND deleted_at IS NULL`, n).Scan(&status, &cur); err != nil {
		return false, err
	}
	if status == "running" || isTerminalStatus(status) {
		return false, fmt.Errorf("任务当前为 %s，不能插队", status)
	}

	// 队首目标 = 现有最小 queued_at - 1ns；没有其它排队任务时给下界常数。
	var oldest sql.NullTime
	_ = m.pg.QueryRow(`SELECT MIN(queued_at) FROM tasks
		WHERE queued=true AND deleted_at IS NULL AND id<>$1
		  AND status NOT IN ('done','failed','timeout')`, n).Scan(&oldest)
	targetNS := minQueuedNano
	if oldest.Valid {
		targetNS = oldest.Time.UnixNano() - 1
	}

	if _, err := m.pg.Exec(`UPDATE tasks SET queued_at=to_timestamp($2::bigint/1000000000.0)
		WHERE id=$1 AND deleted_at IS NULL`, n, targetNS); err != nil {
		return false, err
	}
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(st *taskLifecycleState) { st.QueuedAt = targetNS })
	}
	return true, nil
}

// promoteTaskHTTP 暴露为 POST /api/tasks/{id}/promote。
func (s *Server) promoteTaskHTTP(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	changed, err := s.m.PromoteTask(id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !changed {
		writeErr(w, 409, "任务未能插队（状态不允许）")
		return
	}
	go s.reconcileConcurrency()
	writeJSON(w, 200, map[string]any{"id": id, "ok": true, "position": 1,
		"at": time.Now().Format(time.RFC3339)})
}
