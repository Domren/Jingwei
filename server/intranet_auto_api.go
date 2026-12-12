package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
)

// errIntranetReconFailed 是 recon 完全跑不通时的错误：没有 recon 数据，
// 规则引擎无从判断，硬跑只会产出一堆基于空数据的动作。
var errIntranetReconFailed = errors.New("内网信息收集失败，无法生成决策")

// 内部突防规则引擎的 HTTP 层。
//
// 两个接口刻意分开：
//   - /plan  只算决策、不执行。让人先看「打算在目标上做什么」，再决定跑不跑。
//   - /run   真正执行。默认只跑只读阶段（发现/凭据/提权），横向与持久化必须显式开启。

type intranetAutoReq struct {
	// AllowLateral 开启横向动作（会去连别的机器，破坏性高一个量级）。
	AllowLateral bool `json:"allow_lateral"`
	// AllowPersist 开启持久化动作（会在目标上留落地物）。
	AllowPersist bool `json:"allow_persist"`
	// MaxTargets 限制单次探测目标数。
	MaxTargets int `json:"max_targets"`
	// Phases 只执行指定阶段（留空=全部已允许的阶段）。
	Phases []string `json:"phases"`
	// Rules 只执行指定规则 ID（留空=全部）。
	Rules []string `json:"rules"`
	// DryRun 为真时只返回将要执行的命令，不真的执行。
	DryRun bool `json:"dry_run"`
	// TimeoutSeconds 单条命令超时。
	TimeoutSeconds int `json:"timeout_seconds"`
}

// intranetAutoPlan 组装规则引擎输入。
func (s *Server) intranetAutoPlan(r *http.Request, pg *db.DB, sess *db.IntranetSession, req intranetAutoReq) (IntranetRuleInput, intranetReconResult, error) {
	recon := s.intranetRecon(r.Context(), pg, sess, false)
	if recon.Result.IsError && strings.TrimSpace(recon.Info.Raw) == "" {
		return IntranetRuleInput{}, recon, errIntranetReconFailed
	}
	osKind, _ := s.intranetShellFamily(r.Context(), pg, sess)
	if osKind == "" {
		osKind = intranetOSPosix
	}
	// 是否 root 必须实测：recon 脚本只输出网络信息，不含 uid；
	// 会话 metadata 里也只有 os/shell，没有用户身份。
	// 判错的后果很直接——已经是 root 却仍去跑提权检查，纯属浪费一轮命令。
	isRoot := s.intranetIsRoot(r.Context(), pg, sess, osKind)

	in := IntranetRuleInput{
		Recon:        recon.Info,
		OSKind:       osKind,
		IsRoot:       isRoot,
		MaxTargets:   req.MaxTargets,
		AllowLateral: req.AllowLateral,
		AllowPersist: req.AllowPersist,
	}
	return in, recon, nil
}

// intranetIsRoot 实测当前会话是不是 root/管理员。
// 判不出来时返回 false：宁可多跑几条提权检查，也不要因为误判 root 而漏掉真实机会。
func (s *Server) intranetIsRoot(ctx context.Context, pg *db.DB, sess *db.IntranetSession, osKind string) bool {
	cmd := "id -u 2>/dev/null"
	if osKind == intranetOSWindows {
		cmd = "net session >nul 2>&1 && echo 0 || echo 1"
	}
	out := s.intranetExec(ctx, pg, sess, cmd, 15*time.Second)
	if out.IsError {
		return false
	}
	return strings.TrimSpace(out.Output) == "0"
}

// intranetAutoFilter 按请求过滤决策。
func intranetAutoFilter(decisions []IntranetDecision, req intranetAutoReq) []IntranetDecision {
	if len(req.Phases) == 0 && len(req.Rules) == 0 {
		return decisions
	}
	wantPhase := map[string]bool{}
	for _, p := range req.Phases {
		wantPhase[strings.TrimSpace(p)] = true
	}
	wantRule := map[string]bool{}
	for _, rl := range req.Rules {
		wantRule[strings.TrimSpace(rl)] = true
	}
	out := make([]IntranetDecision, 0, len(decisions))
	for _, d := range decisions {
		if len(req.Phases) > 0 && !wantPhase[string(d.Phase)] {
			continue
		}
		if len(req.Rules) > 0 && !wantRule[d.Rule] {
			continue
		}
		out = append(out, d)
	}
	return out
}

// planIntranetAuto 只算决策，不执行。
func (s *Server) planIntranetAuto(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的会话 ID")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req intranetAutoReq
	_ = decode(r, &req)
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sess, err := s.intranetSession(pg, id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	in, recon, perr := s.intranetAutoPlan(r, pg, sess, req)
	if perr != nil {
		writeErr(w, 400, perr.Error())
		return
	}
	decisions := intranetAutoFilter(EvaluateIntranetRules(in), req)
	writeJSON(w, 200, map[string]any{
		"session_id": sess.ID,
		"os_kind":    in.OSKind,
		"is_root":    in.IsRoot,
		"recon":      recon.Info,
		"decisions":  decisions,
		"note":       "仅规划，未执行；确认后调 /run 执行",
	})
}

// runIntranetAuto 执行决策。
func (s *Server) runIntranetAuto(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效的会话 ID")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req intranetAutoReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sess, err := s.intranetSession(pg, id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	in, recon, perr := s.intranetAutoPlan(r, pg, sess, req)
	if perr != nil {
		writeErr(w, 400, perr.Error())
		return
	}
	decisions := intranetAutoFilter(EvaluateIntranetRules(in), req)

	if req.DryRun {
		writeJSON(w, 200, map[string]any{
			"session_id": sess.ID,
			"dry_run":    true,
			"decisions":  decisions,
		})
		return
	}

	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 300*time.Second {
		timeout = 60 * time.Second
	}

	type executed struct {
		Rule     string              `json:"rule"`
		Phase    IntranetRulePhase   `json:"phase"`
		Reason   string              `json:"reason"`
		Command  string              `json:"command"`
		Target   string              `json:"target,omitempty"`
		Outcome  intranetExecOutcome `json:"outcome"`
		Skipped  bool                `json:"skipped,omitempty"`
		SkipWhy  string              `json:"skip_reason,omitempty"`
		NeedsScp bool                `json:"needs_scope,omitempty"`
	}
	results := make([]executed, 0, len(decisions))
	ran := 0
	for _, d := range decisions {
		item := executed{
			Rule: d.Rule, Phase: d.Phase, Reason: d.Reason,
			Command: d.Command, Target: d.Target, NeedsScp: d.NeedsScope,
		}
		// 横向动作需要范围审批：没批就先跳过，不静默执行。
		if d.NeedsScope {
			item.Skipped = true
			item.SkipWhy = "目标在内网新网段，需要范围审批后才能执行（见 /api/intranet/scope-requests）"
			results = append(results, item)
			continue
		}
		item.Outcome = s.intranetExec(r.Context(), pg, sess, d.Command, timeout)
		ran++
		results = append(results, item)
	}

	writeJSON(w, 200, map[string]any{
		"session_id": sess.ID,
		"os_kind":    in.OSKind,
		"is_root":    in.IsRoot,
		"recon":      recon.Info,
		"results":    results,
		"executed":   ran,
		"skipped":    len(results) - ran,
	})
}

func (s *Server) registerIntranetAuto(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/intranet/sessions/{id}/auto/plan", s.planIntranetAuto)
	mux.HandleFunc("POST /api/intranet/sessions/{id}/auto/run", s.runIntranetAuto)
}
