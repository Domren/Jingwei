package server

import (
	"net/http"

	"github.com/Domren/jingwei/db"
)

// 任务暂停与恢复（2026-12-19）
//
// 四类后台任务原先只有「取消」，没有暂停：升级、腾挪资源、临时让路时想停只能取消，
// 而取消是终态——排队中的任务取消后回不到队列，运行中的任务取消后要重跑。
// 这里补上统一的暂停与恢复：
//
//   - 暂停：queued / running → paused。running 的同时取消执行器 context；
//     先写库再取消，执行器收尾时各表的终态写入都带 status='running' 守卫，
//     不会把「已暂停」覆盖成 failed。
//   - 恢复：paused → queued。扫描任务若留有 POC 分片检查点则从检查点续跑，
//     否则从头重跑（探测/指纹阶段没有检查点）。
//   - 管理器只认领 queued，暂停的任务不会被取走；服务重启只把 running 标成失败，
//     暂停的任务原样保留——这正是「先暂停、升级、再接着干」需要的语义。

// pauseResumeKind 描述一类可暂停任务的操作集合。
type pauseResumeKind struct {
	label string
	pause func(pg *db.DB, id int64) (bool, error)
	// resume 把暂停的任务放回队列。
	resume func(pg *db.DB, id int64) (bool, error)
	// stopRunner 取消执行器 context（暂停运行中的任务时用）。
	stopRunner func(s *Server, id int64)
	// wake 唤醒管理器去认领刚放回队列的任务。
	wake func(s *Server)
}

func scanPauseKind() pauseResumeKind {
	return pauseResumeKind{
		label: "扫描",
		pause: func(pg *db.DB, id int64) (bool, error) { return pg.PauseScanTask(id) },
		resume: func(pg *db.DB, id int64) (bool, error) {
			return pg.ResumeScanTask(id)
		},
		stopRunner: func(s *Server, id int64) {
			if s.scanMgr != nil {
				s.scanMgr.cancelTask(id)
			}
		},
		wake: func(s *Server) {
			if s.scanMgr != nil {
				s.scanMgr.wakeup()
			}
		},
	}
}

func deepPauseKind() pauseResumeKind {
	return pauseResumeKind{
		label: "深度利用",
		pause: func(pg *db.DB, id int64) (bool, error) { return pg.PauseDeepTask(id) },
		resume: func(pg *db.DB, id int64) (bool, error) {
			return pg.ResumeDeepTask(id)
		},
		stopRunner: func(s *Server, id int64) {
			if s.deepMgr != nil {
				s.deepMgr.cancelTask(id)
			}
		},
		wake: func(s *Server) {
			if s.deepMgr != nil {
				s.deepMgr.wakeup()
			}
		},
	}
}

func subdomainPauseKind() pauseResumeKind {
	return pauseResumeKind{
		label: "子域名",
		pause: func(pg *db.DB, id int64) (bool, error) { return pg.PauseSubdomainTask(id) },
		resume: func(pg *db.DB, id int64) (bool, error) {
			return pg.ResumeSubdomainTask(id)
		},
		stopRunner: func(s *Server, id int64) {
			if s.subMgr != nil {
				s.subMgr.cancelTask(id)
			}
		},
		wake: func(s *Server) {
			if s.subMgr != nil {
				s.subMgr.wakeup()
			}
		},
	}
}

func credPauseKind() pauseResumeKind {
	return pauseResumeKind{
		label: "凭据扫描",
		pause: func(pg *db.DB, id int64) (bool, error) { return pg.PauseCredTask(id) },
		resume: func(pg *db.DB, id int64) (bool, error) {
			return pg.ResumeCredTask(id)
		},
		stopRunner: func(s *Server, id int64) {
			if s.credMgr != nil {
				s.credMgr.cancelTask(id)
			}
		},
		wake: func(s *Server) {
			if s.credMgr != nil {
				s.credMgr.wakeup()
			}
		},
	}
}

// pauseTask 暂停一个任务。顺序很重要：先在库里标成 paused，再取消执行器 context——
// 反过来的话，执行器可能在状态还是 running 时就写终态，暂停会被覆盖。
func (s *Server) pauseTask(w http.ResponseWriter, r *http.Request, kind pauseResumeKind) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "任务编号无效")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	changed, err := kind.pause(pg, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !changed {
		writeErr(w, 409, kind.label+"任务不在排队或运行中，无法暂停")
		return
	}
	kind.stopRunner(s, id)
	writeJSON(w, 200, map[string]any{"paused": true, "id": id})
}

// unpauseTask 把暂停的任务放回队列。
func (s *Server) unpauseTask(w http.ResponseWriter, r *http.Request, kind pauseResumeKind) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "任务编号无效")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	changed, err := kind.resume(pg, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !changed {
		writeErr(w, 409, kind.label+"任务不处于已暂停状态，无法恢复")
		return
	}
	kind.wake(s)
	writeJSON(w, 200, map[string]any{"resumed": true, "id": id})
}

func (s *Server) pauseScanTask(w http.ResponseWriter, r *http.Request) {
	s.pauseTask(w, r, scanPauseKind())
}

func (s *Server) unpauseScanTask(w http.ResponseWriter, r *http.Request) {
	s.unpauseTask(w, r, scanPauseKind())
}

func (s *Server) pauseDeepTask(w http.ResponseWriter, r *http.Request) {
	s.pauseTask(w, r, deepPauseKind())
}

func (s *Server) unpauseDeepTask(w http.ResponseWriter, r *http.Request) {
	s.unpauseTask(w, r, deepPauseKind())
}

func (s *Server) pauseSubdomainTask(w http.ResponseWriter, r *http.Request) {
	s.pauseTask(w, r, subdomainPauseKind())
}

func (s *Server) unpauseSubdomainTask(w http.ResponseWriter, r *http.Request) {
	s.unpauseTask(w, r, subdomainPauseKind())
}

func (s *Server) pauseCredTask(w http.ResponseWriter, r *http.Request) {
	s.pauseTask(w, r, credPauseKind())
}

func (s *Server) unpauseCredTask(w http.ResponseWriter, r *http.Request) {
	s.unpauseTask(w, r, credPauseKind())
}

// controlScanTasksBatch 批量暂停/恢复扫描任务。
//
// 单个接口一次只能动一条，而「升级前把所有任务停掉」动辄上千条扫描任务，
// 逐条调用既慢又容易中途失败留半截状态。
func (s *Server) controlScanTasksBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		IDs    []int64 `json:"ids"`
		Action string  `json:"action"` // pause | unpause
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, 400, "请提供任务 ID 列表")
		return
	}
	if len(req.IDs) > 5000 {
		writeErr(w, 400, "单次最多 5000 个任务")
		return
	}
	kind := scanPauseKind()

	type item struct {
		ID     int64  `json:"id"`
		OK     bool   `json:"ok"`
		Status string `json:"status,omitempty"`
	}
	items := make([]item, 0, len(req.IDs))
	changed := 0
	for _, id := range req.IDs {
		var ok bool
		var err error
		switch req.Action {
		case "pause":
			ok, err = kind.pause(pg, id)
			if ok {
				kind.stopRunner(s, id)
			}
		case "unpause":
			ok, err = kind.resume(pg, id)
		default:
			writeErr(w, 400, "action 只支持 pause 或 unpause")
			return
		}
		if err != nil {
			items = append(items, item{ID: id, OK: false, Status: err.Error()})
			continue
		}
		if ok {
			changed++
		}
		items = append(items, item{ID: id, OK: ok})
	}
	if req.Action == "unpause" && changed > 0 {
		kind.wake(s)
	}
	writeJSON(w, 200, map[string]any{
		"action":  req.Action,
		"changed": changed,
		"total":   len(req.IDs),
		"items":   items,
	})
}
