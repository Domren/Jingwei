package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/Domren/jingwei/db"
)

// updateTaskBudget PATCH /api/tasks/{id}/budget
//
// R23：任务预算可续期。此前 max_rounds / max_input_tokens 只在建任务时写进内存
// Task，引擎的 budgetHit 读内存值——对已在跑的任务改库一律无效，于是批量作业只能
// 一刀切（要么 60 轮浅扫，要么 840 轮烧 4 小时、占死槽位）。
//
// 现在引擎每轮从库里读上限，这里把值写进库即生效；同时同步内存字段，让列表/详情
// DTO 立刻显示新预算。0 表示不限。
func (s *Server) updateTaskBudget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		MaxRounds      *int   `json:"max_rounds"`
		MaxInputTokens *int64 `json:"max_input_tokens"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.MaxRounds == nil && req.MaxInputTokens == nil {
		writeErr(w, 400, "至少需要提供 max_rounds 或 max_input_tokens")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rounds, tokens := t.MaxRounds, t.MaxInputTokens
	if mr, mi, err := pg.TaskBudgetLimits(id); err == nil {
		rounds, tokens = mr, mi
	}
	if req.MaxRounds != nil {
		if *req.MaxRounds < 0 {
			writeErr(w, 400, "max_rounds 不能为负（0 = 不限）")
			return
		}
		rounds = *req.MaxRounds
	}
	if req.MaxInputTokens != nil {
		if *req.MaxInputTokens < 0 {
			writeErr(w, 400, "max_input_tokens 不能为负（0 = 不限）")
			return
		}
		tokens = *req.MaxInputTokens
	}
	n, err := pg.UpdateTaskBudget(id, rounds, tokens)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "task not found")
		return
	}
	t.MaxRounds, t.MaxInputTokens = rounds, tokens
	log.Printf("[task] #%s 预算更新：轮数=%d token=%d（下一轮规划起生效）", id, rounds, tokens)
	writeJSON(w, 200, map[string]any{"id": id, "max_rounds": rounds, "max_input_tokens": tokens})
}

var _ = fmt.Sprintf

// inferCompanyIDsFromDescription 从「企业名|域名;域名」这类描述里认企业。
//
// 只认第一个竖线之前的部分，且要求像机构名（含公司/厂/中心/学校…等词），避免把
// 「漏扫 · 某目标 · a.com」这类自由描述误判成企业。
func (s *Server) inferCompanyIDsFromDescription(description string) []int64 {
	desc := strings.TrimSpace(description)
	if desc == "" || !strings.Contains(desc, "|") {
		return nil
	}
	name := strings.TrimSpace(strings.SplitN(desc, "|", 2)[0])
	name = strings.TrimSpace(strings.Trim(name, "·—-"))
	if n := len([]rune(name)); n < 4 || n > 80 {
		return nil
	}
	orgWords := []string{"公司", "厂", "中心", "学校", "中学", "小学", "大学", "学院", "医院",
		"卫生院", "研究院", "研究所", "事务所", "工作室", "集团", "协会", "学会", "商会",
		"委员会", "合作社", "门市部", "经营部", "服务中心", "局", "院", "站", "馆", "园", "社"}
	hit := false
	for _, w := range orgWords {
		if strings.Contains(name, w) {
			hit = true
			break
		}
	}
	if !hit {
		return nil
	}
	cs := s.companyStore()
	if cs == nil {
		return nil
	}
	id, _, err := cs.UpsertCompany(name, "")
	if err != nil || id <= 0 {
		return nil
	}
	return []int64{id}
}

var _ = db.Activity{}
