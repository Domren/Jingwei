package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/scanner"
)

// 对话 / 任务共用的侦察工具。
//
// 之前 ChatAgent 只有 SDK 基础工具，用户在对话里输入企业名称时它没有 query_icp、
// 也没有子域名枚举，只能靠 Bash 手写 HTTP 去查——两者口径必然和任务侧不一致。
// 这里把平台既有的侦察能力抽成 host 工具，由 server 注入给 ChatAgent。

// chatReconTools 是注入给对话 agent 的平台工具集。
func (s *Server) chatReconTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolQueryICP(),
		s.toolEnumerateSubdomains(),
		s.toolRunAutomatedScan(),
	}
}

// toolEnumerateSubdomains 让对话 agent 发起子域名枚举。
// 授权口径与 HTTP 入口完全一致：先过 guard；被客户授权清单拦下时，再看是否落在
// 某个活跃任务的目标范围内（任务即授权）。两条路都不通才拒绝。
func (s *Server) toolEnumerateSubdomains() actool.CoreTool {
	return wrTool("enumerate_subdomains",
		"对根域名发起子域名枚举（DNS 字典 + 证书透明度等公开来源），任务会落库并在「子域名」页可见。"+
			"用于拿到企业域名后展开资产面。目标必须落在某个活跃任务范围内，否则会被平台拒绝——"+
			"被拒时把原因告诉用户，并建议先建一个以该域名为目标的任务（任务即授权）。",
		objSchema(map[string]any{
			"roots": strArrayParam("根域名列表，如 example.com（不要带协议和路径）"),
			"name":  strParam("任务名称（可省略，自动生成）"),
		}, "roots"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Roots []string `json:"roots"`
				Name  string   `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if len(a.Roots) == 0 {
				return actool.Errorf("roots 至少给一个根域名"), nil
			}
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("平台未就绪"), nil
			}
			roots, err := scanner.SubdomainRootsFromTargets(a.Roots)
			if err != nil {
				return actool.Errorf("根域名无效: " + err.Error()), nil
			}
			if deny, _ := guardCheckTargets(s.admissionPolicy(), nil, roots); deny != "" {
				if ok, why := s.rootsWithinActiveTaskScope(roots); !ok {
					return actool.Errorf("目标被平台拒绝，未发起任何查询：" + why), nil
				}
			}
			name := strings.TrimSpace(a.Name)
			if name == "" {
				name = "子域名枚举 " + strings.Join(roots, ", ")
			}
			task, err := s.m.pg.CreateSubdomainTask(db.SubdomainTaskInput{
				Name:    name,
				Targets: roots,
				Options: map[string]any{},
			})
			if err != nil {
				return actool.Errorf("创建枚举任务失败: " + err.Error()), nil
			}
			if s.subMgr != nil {
				s.subMgr.wakeup()
			}
			return jsonResult(map[string]any{
				"task_id": task.ID,
				"name":    task.Name,
				"roots":   roots,
				"status":  task.Status,
				"hint":    fmt.Sprintf("枚举在后台执行，可在「子域名」页或用 task_id=%d 查进度与结果。", task.ID),
			})
		})
}
