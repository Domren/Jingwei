package server

import (
	"net/http"
	"strconv"
	"strings"
)

// P1 2026-12-17: 正式的「重开任务」接口。
//
// 背景：done/failed/paused 任务此前只能靠 goal 编辑（addGoal/editGoal）的
// 副作用复活——那两条路径本意是「人工改目标后让 planner 重判」，拿它当
// reopen 用既别扭又不可靠（批量时 12/102 个首次 PATCH 不生效，需改文本
// 二次触发）。本文件提供显式语义：只做复活、不改目标、明确返回状态。
//
// 复活复用被引擎验证过的 reviveTask → admitTask(t,"resume") 通路，与 goal
// 编辑完全同源，所以行为一致，但不再依赖「必须写一条 goal」这个副作用。
func (s *Server) reopenTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法重开")
		return
	}
	defer s.engine.decInflight(t.ID)

	before := eTaskStatus(s, t.ID)
	s.reviveTask(t)
	after := eTaskStatus(s, t.ID)
	writeJSON(w, 200, map[string]any{
		"id": t.ID, "ok": true,
		"status_before": before, "status_after": after,
		"name": t.Name,
	})
}

// reopenTasksBatch 批量重开，复用 control/batch 的入参口径（task_ids 为字符串数组）。
func (s *Server) reopenTasksBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req struct {
		TaskIDs []string `json:"task_ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	taskIDs := normalizeBatchTaskIDs(req.TaskIDs)
	if len(taskIDs) == 0 || len(taskIDs) > maxBatchControlIDs {
		writeErr(w, 400, "task_ids 数量不合法")
		return
	}
	items := make([]map[string]any, 0, len(taskIDs))
	for _, parsed := range taskIDs {
		item := map[string]any{"id": parsed.id}
		if !parsed.valid {
			item["ok"], item["error"] = false, "bad task id"
			items = append(items, item)
			continue
		}
		t, ok := s.m.Task(parsed.id)
		if !ok {
			item["ok"], item["error"] = false, "task not found"
			items = append(items, item)
			continue
		}
		if !s.engine.beginTaskOperation(t.ID) {
			item["ok"], item["error"] = false, "任务正在删除"
			items = append(items, item)
			continue
		}
		before := eTaskStatus(s, t.ID)
		s.reviveTask(t)
		s.engine.decInflight(t.ID)
		item["ok"] = true
		item["status_before"] = before
		item["status_after"] = eTaskStatus(s, t.ID)
		items = append(items, item)
	}
	okCount := 0
	for _, it := range items {
		if v, _ := it["ok"].(bool); v {
			okCount++
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "ok": okCount, "total": len(items)})
}

func eTaskStatus(s *Server, id string) string {
	if s == nil || s.m == nil {
		return ""
	}
	return s.m.TaskStatus(id)
}

// reopenByID 供内部调用：按数字 id 重开，返回是否成功。
func (s *Server) reopenByID(id int64) bool {
	if s == nil || s.m == nil {
		return false
	}
	t, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok {
		return false
	}
	s.reviveTask(t)
	return true
}

// normalizeReopenIDs 把逗号/空格分隔的 id 串解析为字符串数组，供运维脚本使用。
func normalizeReopenIDs(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if v := strings.TrimSpace(f); v != "" {
			out = append(out, v)
		}
	}
	return out
}
