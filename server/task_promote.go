package server

import (
	"database/sql"
	"errors"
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
// 把 DB 与内存里的 queued_at 都设为「当前最小排队时间 - 1 毫秒」，
// reconcileConcurrency 的 sort 依据同一字段，因此下一次对账即按新顺序准入。
//
// 只接受真正在排队（queued=true 且 status=queued）的任务；paused/created/running/终态不动。
func (m *Manager) PromoteTask(id string) (bool, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil || n <= 0 {
		return false, fmt.Errorf("bad task id")
	}
	if m.pg == nil {
		return false, fmt.Errorf("数据库未就绪，无法插队")
	}
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()

	// 状态白名单：只有真正在排队（queued=true）的任务才能插队。
	// 修复 2026-12-17：旧代码只拦 running/终态，放行了 paused/created——
	// 但它们 queued=false 不在调度队列，改 queued_at 无效；resume 时还会被
	// applyTaskAdmission 覆写成 now()，插队实际丢失。
	var status string
	var queued bool
	var cur sql.NullTime
	if err := m.pg.QueryRow(`SELECT status, queued, queued_at FROM tasks WHERE id=$1 AND deleted_at IS NULL`, n).Scan(&status, &queued, &cur); err != nil {
		return false, err
	}
	if !queued || status != "queued" {
		return false, fmt.Errorf("任务当前为 %s（排队中=%v），只有排队中的任务能插队", status, queued)
	}

	// 队首目标 = 现有最小 queued_at - 1ms。
	// 修复 2026-12-17：原 -1ns 会被 PostgreSQL timestamptz 的微秒精度
	// （及 float64 在该量级 ~238ns 的步长）吞掉，连续插队与原队首打平，
	// 退化成按 task.ID 排序、插队失效。1ms 远大于两者精度，稳定在前。
	var oldest sql.NullTime
	_ = m.pg.QueryRow(`SELECT MIN(queued_at) FROM tasks
		WHERE queued=true AND deleted_at IS NULL AND id<>$1
		  AND status NOT IN ('done','failed','timeout')`, n).Scan(&oldest)
	targetNS := minQueuedNano
	if oldest.Valid {
		targetNS = oldest.Time.Add(-time.Millisecond).UnixNano()
	}

	if _, err := m.pg.Exec(`UPDATE tasks SET queued_at=to_timestamp($2::bigint/1000000000.0)
		WHERE id=$1 AND deleted_at IS NULL`, n, targetNS); err != nil {
		return false, err
	}
	// 用规范化后的数字 id 查找内存任务（原代码用未规范化的入参 id）。
	if t := m.tasks[strconv.FormatInt(n, 10)]; t != nil {
		t.updateLifecycle(func(st *taskLifecycleState) { st.QueuedAt = targetNS })
	}
	return true, nil
}

// promoteTaskHTTP 暴露为 POST /api/tasks/{id}/promote。
func (s *Server) promoteTaskHTTP(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	changed, err := s.m.PromoteTask(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "任务不存在，无法插队")
			return
		}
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
