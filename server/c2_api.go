package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Domren/jingwei/db"
)

// C2 的 HTTP 层。
//
// 路由挂在 /api/c2 下：agent 是「被编排的 webshell」，与 /api/deep/webshells 的
// 静态登记不同——C2 侧多了心跳调度与任务队列，生命周期由调度器管。

type c2AgentReq struct {
	WebshellID    int64  `json:"webshell_id"`
	Name          string `json:"name"`
	SleepSeconds  int    `json:"sleep_seconds"`
	JitterPercent int    `json:"jitter_percent"`
	Status        string `json:"status"`
}

type c2TaskReq struct {
	Command string `json:"command"`
}

// createC2Agent 把 webshell 注册成 agent 并起调度循环。
func (s *Server) createC2Agent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req c2AgentReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	in := C2CreateAgentInput{
		WebshellID:    req.WebshellID,
		Name:          req.Name,
		SleepSeconds:  req.SleepSeconds,
		JitterPercent: req.JitterPercent,
	}
	if err := c2ValidateAgentInput(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// 注册前确认这个 webshell 真的能当 agent 用，避免建了 agent 却永远跑不起来。
	if _, err := c2ShellReady(pg, req.WebshellID); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	agent, created, err := pg.CreateC2Agent(db.C2AgentInput{
		WebshellID:    req.WebshellID,
		Name:          req.Name,
		SleepSeconds:  req.SleepSeconds,
		JitterPercent: req.JitterPercent,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	c2Sched.setServer(s)
	c2Sched.start(s.ctx, agent.ID, pg)
	// created=false 表示复用并更新了已有 agent：调用方要能区分，
	// 否则会以为新建了一个、随后按新名字去查却查不到。
	writeJSON(w, 200, map[string]any{"agent": agent, "created": created})
}

func (s *Server) listC2Agents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agents, err := pg.ListC2Agents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 附上调度器是否在跑：库里有记录但调度器没起来（平台重启后）要让人看见。
	out := make([]map[string]any, 0, len(agents))
	for _, a := range agents {
		out = append(out, map[string]any{
			"agent":     a,
			"scheduled": c2Sched.isRunning(a.ID),
		})
	}
	writeJSON(w, 200, map[string]any{"agents": out})
}

func (s *Server) getC2Agent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 agent ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agent, err := pg.GetC2Agent(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if agent == nil {
		writeErr(w, 404, "agent 不存在")
		return
	}
	pending, _ := pg.CountC2PendingTasks(id)
	writeJSON(w, 200, map[string]any{
		"agent":         agent,
		"scheduled":     c2Sched.isRunning(id),
		"pending_tasks": pending,
	})
}

// updateC2Agent 改心跳节奏/状态。status=paused 会让调度器只睡不做。
func (s *Server) updateC2Agent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 agent ID")
		return
	}
	var req c2AgentReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.SleepSeconds < 0 || req.SleepSeconds > 86400 {
		writeErr(w, 400, "sleep_seconds 必须在 0-86400 之间")
		return
	}
	if req.JitterPercent < 0 || req.JitterPercent > 90 {
		writeErr(w, 400, "jitter_percent 必须在 0-90 之间")
		return
	}
	if st := strings.TrimSpace(req.Status); st != "" {
		switch st {
		case db.C2AgentIdle, db.C2AgentActive, db.C2AgentOffline, db.C2AgentPaused:
		default:
			writeErr(w, 400, "status 必须是 idle/active/offline/paused")
			return
		}
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agent, err := pg.UpdateC2AgentConfig(id, req.SleepSeconds, req.JitterPercent, req.Status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if agent == nil {
		writeErr(w, 404, "agent 不存在")
		return
	}
	// 从暂停恢复时重新起调度循环。
	if agent.Status != db.C2AgentPaused && !c2Sched.isRunning(id) {
		c2Sched.setServer(s)
		c2Sched.start(s.ctx, id, pg)
	}
	writeJSON(w, 200, map[string]any{"agent": agent, "scheduled": c2Sched.isRunning(id)})
}

func (s *Server) deleteC2Agent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 agent ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	c2Sched.stop(id)
	if err := pg.DeleteC2Agent(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

// createC2Task 入队一条任务，等下一次心跳执行。
func (s *Server) createC2Task(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 agent ID")
		return
	}
	var req c2TaskReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if strings.TrimSpace(req.Command) == "" {
		writeErr(w, 400, "command 不能为空")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agent, err := pg.GetC2Agent(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if agent == nil {
		writeErr(w, 404, "agent 不存在")
		return
	}
	task, err := pg.CreateC2Task(id, req.Command)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task": task,
		"note": "任务已入队，将在 agent 下一次心跳时执行",
	})
}

func (s *Server) listC2Tasks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agentID := int64(0)
	if v := strings.TrimSpace(r.URL.Query().Get("agent_id")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			agentID = n
		}
	}
	limit := 100
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			limit = int(n)
		}
	}
	tasks, err := pg.ListC2Tasks(agentID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"tasks": tasks})
}

func (s *Server) getC2Task(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	task, err := pg.GetC2Task(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if task == nil {
		writeErr(w, 404, "任务不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"task": task})
}

func (s *Server) cancelC2Task(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的任务 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	task, err := pg.CancelC2Task(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if task == nil {
		writeErr(w, 400, "任务不存在或已经开始执行（正在目标上跑的命令取消不掉，只能等它跑完）")
		return
	}
	writeJSON(w, 200, map[string]any{"task": task})
}

// runC2TaskNow 让 agent 立刻执行一条任务，不等心跳周期。
func (s *Server) runC2TaskNow(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的 agent ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	agent, err := pg.GetC2Agent(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if agent == nil {
		writeErr(w, 404, "agent 不存在")
		return
	}
	c2Sched.setServer(s)

	// 记下执行前每条任务的状态，用来识别「刚跑完的那条」：
	// FIFO 下被执行的是最旧的 pending 任务，它在执行前就已在库里，
	// 不能靠「新增 ID」来认，只能靠状态从 pending 推进到 done/failed。
	before, _ := pg.ListC2Tasks(id, 100)
	beforeStatus := map[int64]string{}
	for _, t := range before {
		beforeStatus[t.ID] = t.Status
	}

	// 同步跑一次：让调用方立刻拿到结果，而不是去轮询任务状态。
	c2Sched.beatOnce(r.Context(), pg, s, agent)

	after, _ := pg.ListC2Tasks(id, 100)
	var executed *db.C2Task
	for _, t := range after {
		prev, known := beforeStatus[t.ID]
		if !known {
			continue
		}
		if prev == db.C2TaskPending && (t.Status == db.C2TaskDone || t.Status == db.C2TaskFailed) {
			executed = t
			break
		}
	}
	writeJSON(w, 200, map[string]any{
		"ran":      true,
		"agent":    agent,
		"executed": executed, // nil 表示队列为空、这次只做了探活
	})
}

func (s *Server) registerC2(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/c2/agents", s.createC2Agent)
	mux.HandleFunc("GET /api/c2/agents", s.listC2Agents)
	mux.HandleFunc("GET /api/c2/agents/{id}", s.getC2Agent)
	mux.HandleFunc("PATCH /api/c2/agents/{id}", s.updateC2Agent)
	mux.HandleFunc("DELETE /api/c2/agents/{id}", s.deleteC2Agent)
	mux.HandleFunc("POST /api/c2/agents/{id}/tasks", s.createC2Task)
	mux.HandleFunc("POST /api/c2/agents/{id}/run", s.runC2TaskNow)
	mux.HandleFunc("GET /api/c2/tasks", s.listC2Tasks)
	mux.HandleFunc("GET /api/c2/tasks/{id}", s.getC2Task)
	mux.HandleFunc("POST /api/c2/tasks/{id}/cancel", s.cancelC2Task)
}
