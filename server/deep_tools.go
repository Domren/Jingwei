package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/guard"
	"github.com/Domren/jingwei/intercept"
	"github.com/Domren/jingwei/scanner"
)

// deepTools exposes the automatic verification/exploitation capabilities to
// LLM agents. Each tool queues a real deep task (so progress/evidence are
// persisted exactly like the scan pipeline) and waits for its result.
func (s *Server) deepTools() []actool.CoreTool {
	return append([]actool.CoreTool{
		s.toolRunAutomatedScan(),
		s.toolVerifyVulnerability(),
		s.toolExploitVulnerability(),
		s.toolVerifySQLI(),
		s.toolVerifyXSS(),
		s.toolVerifyLogic(),
		s.toolWAFBypass(),
		s.toolVerifyRCE(),
		s.toolInjectWebshell(),
		s.toolWebshellRegister(),
		s.toolGetDeepTask(),
		s.toolSolveSliderCaptcha(),
	}, append(s.credscanTools(), append(s.intranetTools(), append(s.icpTools(), s.resourceTools()...)...)...)...)
}

type deepToolInput struct {
	Target      string   `json:"target"`
	TemplateIDs []string `json:"template_ids"`
	POCIDs      []int64  `json:"poc_ids"`
	FindingIDs  []int64  `json:"finding_ids"`
	Repeats     int      `json:"repeats"`
	WriteFind   *bool    `json:"write_finding"`
	JavaChains  string   `json:"java_chains"`
	JavaCmd     string   `json:"java_cmd"`
	WaitSeconds int      `json:"wait_seconds"`
	QueueOnly   bool     `json:"queue_only"`

	URLs       []string          `json:"urls"`
	Params     []string          `json:"params"`
	Cookie     string            `json:"cookie"`
	Headers    []string          `json:"headers"`
	Extra      map[string]string `json:"extra"`
	MaxPoint   int               `json:"max_points"`
	Level      int               `json:"level"`
	Risk       int               `json:"risk"`
	Techniques string            `json:"techniques"`
	DBMS       string            `json:"dbms"`
	Workers    int               `json:"workers"`
	RateLimit  int               `json:"rate_limit"`
	Stored     bool              `json:"stored"`
	StoredURL  string            `json:"stored_url"`
	// 逻辑漏洞探测参数
	LowPrivCookie  string `json:"low_priv_cookie"`
	HighPrivCookie string `json:"high_priv_cookie"`
	AllowUpload    *bool  `json:"allow_upload"`
	Concurrency    int    `json:"concurrency"`
	Points     []struct {
		URL        string   `json:"url"`
		Method     string   `json:"method"`
		Data       string   `json:"data"`
		TemplateID string   `json:"template_id"`
		Params     []string `json:"params"`
		FindingIDs []int64  `json:"finding_ids"`
	} `json:"points"`

	Path     string   `json:"path"`
	Param    string   `json:"param"`
	Payload  string   `json:"payload"`
	Keywords []string `json:"keywords"`

	UploadURL string `json:"upload_url"`
	LandURL   string `json:"land_url"`
	ShellType string `json:"shell_type"`
	Password  string `json:"password"`
	FieldName string `json:"field_name"`
	FileName  string `json:"file_name"`

	TaskID int64 `json:"task_id"`

	// RCE 验证阶梯参数（P9）。rce_level 为本次请求级别（1 回连证明 / 2 无害命令 /
	// 3 读文件 / 4 写文件），rce_achieved 为当前已达级别；rce_* 开关为 false 时
	// 对应级别被独立关闭。这些参数会写进 deep task 的 params，由 guard.RCEGate
	// 在入队前做代码级裁决——模型提示词自律不替代闸门。
	RCELevel    int   `json:"rce_level"`
	RCEAchieved int   `json:"rce_achieved"`
	RCECallback *bool `json:"rce_callback"`
	RCEHarmless *bool `json:"rce_harmless"`
	RCERead     *bool `json:"rce_read"`
	RCEWrite    *bool `json:"rce_write"`
}

func (s *Server) toolVerifyVulnerability() actool.CoreTool {
	return wrTool("verify_vulnerability",
		"对已授权目标做漏洞验证：用指定 POC 模板（或按目标指纹自动匹配）重放，并自动调用 java-chains 处理 Java 反序列化。命中会按反证规则判定为 confirmed 或 needs_review（证据不足）；若传入 finding_ids，confirmed 会把对应发现置为已确认并追加证据。任务串行执行，工具会等待结果；命中与证据写入深度任务记录。",
		objSchema(map[string]any{
			"target":       strParam("目标 URL，例如 https://example.com"),
			"template_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "nuclei 模板 ID 列表（可选；来自 POC 库或漏扫结果）"},
			"poc_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "POC 库记录 ID 列表（可选）"},
			"finding_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要回写确认的发现 ID 列表（可选；确认命中后置为 confirmed）"},
			"repeats":      map[string]any{"type": "integer", "description": "复现次数，1-3，默认 1"},
			"java_chains":  strParam("Java 反序列化时是否自动调用 java-chains：auto（默认）或 off"),
			"java_cmd":     strParam("java-chains 验证命令，默认 id"),
			"wait_seconds": map[string]any{"type": "integer", "description": "等待任务完成的秒数，默认 180，最大 600"},
		}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runDeepTool(ctx, in, db.DeepTaskVerify)
		})
}

func (s *Server) toolExploitVulnerability() actool.CoreTool {
	return wrTool("exploit_vulnerability",
		"对已授权目标做漏洞利用验证：重放 POC 或按指纹自动选模板，保留请求/响应证据，自动调用 java-chains 验证 Java 反序列化；命中会按反证规则判定为 confirmed 或 needs_review。默认把 confirmed 命中写入「发现」；若传入 finding_ids，则改为确认并回写这些既有发现。任务串行执行并等待结果。",
		objSchema(map[string]any{
			"target":        strParam("目标 URL"),
			"template_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "nuclei 模板 ID 列表（可选）"},
			"poc_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "POC 库记录 ID 列表（可选）"},
			"finding_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要回写确认的发现 ID 列表（可选；提供后不再新建发现）"},
			"write_finding": map[string]any{"type": "boolean", "description": "confirmed 命中后写入发现，默认 true"},
			"java_chains":   strParam("auto（默认）或 off"),
			"java_cmd":      strParam("java-chains 验证命令，默认 id"),
			"wait_seconds":  map[string]any{"type": "integer", "description": "等待秒数，默认 180，最大 600"},
		}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runDeepTool(ctx, in, db.DeepTaskExploit)
		})
}

// toolVerifySQLI and toolVerifyXSS expose the specialized injection verifiers.
// A POC template only proves a response looked interesting; these queue sqlmap /
// dalfox, which prove or reject that the parameter really is an injection point,
// then replay the proved payload so the finding carries raw packets.
func (s *Server) toolVerifySQLI() actool.CoreTool {
	return wrTool("verify_sqli",
		"用 sqlmap 对已授权目标做 SQL 注入专项验证，代替 POC 模板判定：传入带参数的 URL 或注入点列表，sqlmap 仅做检测（不取数、不枚举库表）；确认后原样复放证明 payload，并保存未注入的对照请求，两侧原始 HTTP 报文写入证据；提供 finding_ids 时把对应发现置为已确认。登录站点必须传 cookie（如 PHPSESSID=…）。level 上限 3、risk 上限 2。宽字节（GBK 等多字节字符集）注入不在 sqlmap 的 payload 范围内：这类点改由对照复放判定，payload 仍能改变响应则确认，否则记为未复现。",
		objSchema(map[string]any{
			"urls":         strArrayParam("注入点完整 URL 列表（含参数），例如 http://host/sqli_str.php?name=1&submit=%E6%9F%A5%E8%AF%A2"),
			"points":       probePointSchema(),
			"target":       strParam("任务归属目标 URL（可选，默认取第一个注入点）"),
			"params":       strArrayParam("只测试这些参数名（可选，缩小检测范围）"),
			"cookie":       strParam("会话 Cookie，例如 PHPSESSID=…（登录站点必填）"),
			"headers":      strArrayParam("附加请求头，形如 X-Forwarded-For: 127.0.0.1（可选）"),
			"level":        intArgSchema("sqlmap 检测等级 1-3，默认 3"),
			"risk":         intArgSchema("sqlmap 风险等级 1-2，默认 2"),
			"techniques":   strParam("限定注入技术，BEUSQT 的子集，如 BEU（可选）"),
			"dbms":         strParam("后端数据库提示，如 mysql（可选）"),
			"max_points":   intArgSchema("最多验证的注入点数，默认 8，最大 50"),
			"finding_ids":  intArrayParam("要回写确认的发现 ID 列表（可选）"),
			"wait_seconds": intArgSchema("等待任务完成的秒数，默认 300，最大 600"),
			"queue_only":   map[string]any{"type": "boolean", "description": "true=只排队不等结果，工具立刻返回深度任务 ID，结论与原始报文跑完后自动回写 finding_ids；本意图剩余时间不足以等完时使用（默认省略=等待）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runDeepTool(ctx, in, db.DeepTaskSQLiProbe)
		})
}

func (s *Server) toolVerifyXSS() actool.CoreTool {
	return wrTool("verify_xss",
		"用 dalfox 对已授权目标做 XSS 专项验证，代替 POC 模板判定：传入带参数的 URL 或注入点列表（POST 用 points 携带原始请求体）。只有可执行的 verified 结论才算确认，仅反射时记为 needs_review；确认后复放证明请求，把原始 HTTP 报文写入证据，并按 finding_ids 回写发现。参数值不在响应中回显的点（盲打、存储型、需浏览器交互的 DOM 输出）超出 dalfox 的判定范围，其阴性结论不撤销原判定，记为 tool_uncovered。",
		objSchema(map[string]any{
			"urls":         strArrayParam("注入点完整 URL 列表（含参数），例如 http://host/xss_reflected_get.php?message=test&submit=submit"),
			"points":       probePointSchema(),
			"target":       strParam("任务归属目标 URL（可选，默认取第一个注入点）"),
			"params":       strArrayParam("只测试这些参数名（可选）"),
			"cookie":       strParam("会话 Cookie（登录站点必填）"),
			"headers":      strArrayParam("附加请求头（可选）"),
			"workers":      intArgSchema("dalfox 并发 1-20，默认 8"),
			"rate_limit":   intArgSchema("每秒请求数 1-200，默认 20"),
			"stored":       map[string]any{"type": "boolean", "description": "存储型 XSS：先提交再访问展示页，默认 false"},
			"stored_url":   strParam("存储型 XSS 的展示页 URL（stored=true 时使用）"),
			"max_points":   intArgSchema("最多验证的注入点数，默认 8，最大 20"),
			"finding_ids":  intArrayParam("要回写确认的发现 ID 列表（可选）"),
			"wait_seconds": intArgSchema("等待任务完成的秒数，默认 300，最大 600"),
			"queue_only":   map[string]any{"type": "boolean", "description": "true=只排队不等结果，工具立刻返回深度任务 ID，结论与原始报文跑完后自动回写 finding_ids；本意图剩余时间不足以等完时使用（默认省略=等待）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runDeepTool(ctx, in, db.DeepTaskXSSProbe)
		})
}

// toolVerifyLogic 暴露确定性逻辑漏洞探测：未授权访问/水平越权/垂直越权/认证绕过/未授权上传。
// 与 AI 手工越权测试同一判定标准，但内置成不依赖 LLM 的固定基线。安全闸在 scanner 层硬约束：
// 只读方法、跳过 delete/remove 等写端点、上传仅无害 .txt 标记，只证明存在性。
func (s *Server) toolVerifyLogic() actool.CoreTool {
	return wrTool("verify_logic",
		"对已授权 Web 目标做逻辑漏洞专项探测（确定性、全自动、只证明存在性）：未授权访问（去凭据仍拿到受保护数据）、水平越权 IDOR（改 id 拿他人数据）、垂直越权（低权会话访问管理端点）、认证绕过（路径归一化变形）、未授权文件上传（仅上传无害 .txt 检测标记，绝不上传可执行载体）。传入接口 URL 列表或 points；登录站点传 cookie，垂直越权另传 low_priv_cookie。内置高危拦截：DELETE/PUT/PATCH 与 delete/remove/drop/destroy 等写端点一律跳过，一个包都不发。",
		objSchema(map[string]any{
			"urls":            strArrayParam("待测接口完整 URL 列表，例如 http://host/api/user/info"),
			"points":          probePointSchema(),
			"target":          strParam("任务归属目标 URL（可选，默认取第一个接口）"),
			"cookie":          strParam("会话 Cookie（登录站点必填，用于越权对照）"),
			"low_priv_cookie": strParam("低权限会话 Cookie（垂直越权用，可选）"),
			"high_priv_cookie": strParam("高权限会话 Cookie（对照基线用，可选）"),
			"allow_upload":    map[string]any{"type": "boolean", "description": "是否做未授权上传探测（仅无害 .txt），默认 true"},
			"max_points":      intArgSchema("最多探测的接口数，默认 200"),
			"concurrency":     intArgSchema("并发 1-16，默认 6"),
			"wait_seconds":    intArgSchema("等待任务完成的秒数，默认 300，最大 600"),
			"queue_only":      map[string]any{"type": "boolean", "description": "true=只排队不等结果（默认省略=等待）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runDeepTool(ctx, in, db.DeepTaskLogicProbe)
		})
}

// toolVerifyRCE exposes the code-gated RCE verification ladder. The four levels are
// 回连证明(1) → 无害命令(2) → 读文件(3) → 写文件(4). Each level can be switched off
// independently; requesting a level above achieved+1 is a jump that MUST be approved
// by a human through the intercept ask/decide path before the task is even queued.
// Prompt-level self-discipline in the sidecar is never the enforcement point: the
// guard.RCEGate code gate is.
func (s *Server) toolVerifyRCE() actool.CoreTool {
	return wrTool("verify_rce",
		"对已授权目标做 RCE 验证阶梯：回连证明(1) → 无害命令(2) → 读文件(3) → 写文件(4)，逐级授权。跳级（请求的级别超过当前已达级别+1）必须由操作员人工审批，审批拒绝会进入审批记录；四级各自可用 rce_* 开关独立关闭，关闭后连跳级审批也不放行。本工具在入队前由代码闸门裁决，模型提示词自律不替代闸门。",
		objSchema(map[string]any{
			"target":       strParam("任务归属的目标 URL / 主机"),
			"rce_level":    intArgSchema("本次请求的级别：1 回连证明 / 2 无害命令 / 3 读文件 / 4 写文件，默认 1"),
			"rce_achieved": intArgSchema("当前已达级别（0 表示尚未验证），默认 0"),
			"rce_callback": map[string]any{"type": "boolean", "description": "允许第 1 级回连证明，默认 true；false 独立关闭该级"},
			"rce_harmless": map[string]any{"type": "boolean", "description": "允许第 2 级无害命令，默认 true"},
			"rce_read":     map[string]any{"type": "boolean", "description": "允许第 3 级读文件，默认 true"},
			"rce_write":    map[string]any{"type": "boolean", "description": "允许第 4 级写文件，默认 true"},
			"wait_seconds": intArgSchema("等待任务完成的秒数，默认 180，最大 600"),
			"queue_only":   map[string]any{"type": "boolean", "description": "true=只排队不等结果（默认省略=等待）"},
		}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runDeepTool(ctx, in, db.DeepTaskRCE)
		})
}

// rceSwitch turns an optional JSON bool into a switch value; unset means enabled.
func rceSwitch(v *bool) bool {
	if v == nil {
		return true
	}
	return *v
}

func probePointSchema() map[string]any {
	return map[string]any{
		"type":        "array",
		"description": "注入点列表（可选，比 urls 更精确：支持 POST 报文、参数名与逐点发现 ID）",
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":         map[string]any{"type": "string", "description": "注入点完整 URL（含参数）"},
				"method":      map[string]any{"type": "string", "description": "GET 或 POST，默认 GET"},
				"data":        map[string]any{"type": "string", "description": "POST 原始请求体，例如 name=1&submit=%E6%9F%A5%E8%AF%A2"},
				"template_id": map[string]any{"type": "string", "description": "关联的 POC 模板 ID（可选）"},
				"params":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "该点只测这些参数名（可选）"},
				"finding_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "该点对应的发现 ID（可选）"},
			},
		},
	}
}

func strArrayParam(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func intArrayParam(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": desc}
}

func intArgSchema(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func (s *Server) toolWAFBypass() actool.CoreTool {
	return wrTool("test_waf_bypass",
		"对已授权目标识别 WAF 并测试多种绕过变形（编码、大小写、路径、请求头等），逐条记录是否绕过。适合在 POC 被拦截或需要确认 WAF 防护时调用。",
		objSchema(map[string]any{
			"target":       strParam("目标 URL（base_url）"),
			"path":         strParam("探测路径，默认 /"),
			"param":        strParam("参数名（可选）"),
			"payload":      strParam("攻击载荷，默认 SQL 注入串"),
			"keywords":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "判断绕过成功的响应关键词（可选）"},
			"wait_seconds": map[string]any{"type": "integer", "description": "等待秒数，默认 120，最大 600"},
		}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			// 死磕护栏：同目标同路径 30 分钟内最多 2 次。WAF 绕过是典型的
			// 「再试一次就好了」陷阱，靠 agent 自觉收不住，这里硬拦。
			var a struct {
				Target string `json:"target"`
				Path   string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Target) != "" {
				if ok, used, wait := wafGuard.AllowWAFBypass(a.Target, a.Path); !ok {
					return actool.Errorf(fmt.Sprintf(
						"该目标同路径已尝试 %d 次 WAF 绕过（上限 %d 次 / 30 分钟），本次不再执行。"+
							"建议：把 WAF 拦截情况记进发现或任务日志，转向其他路径/参数/子域；"+
							"确需强制重试请等 %d 分钟，或由人工在界面里操作。",
						used, maxWAFBypassPerTarget, int(wait.Minutes())+1)), nil
				}
			}
			return s.runDeepTool(ctx, in, db.DeepTaskWAFBypass)
		})
}

func (s *Server) toolInjectWebshell() actool.CoreTool {
	return wrTool("inject_webshell",
		"向已授权目标的上传接口尝试投放 webshell，并在提供落地地址时验证存活；成功后会登记到 Webshell 管理。仅在明确授权且可控的测试环境使用。落地地址若已登记为受管壳，这次上传覆盖的就是那个文件：平台改写原有那条记录（id 不变、密钥与载荷指纹换成新的、旧的受管资源台账按「被覆盖」释放），不会再新增第二行，也不会让绑在旧壳上的会话悬着。",
		objSchema(map[string]any{
			"upload_url": strParam("上传接口完整 URL"),
			"land_url":   strParam("webshell 落地 URL（可选，用于存活验证）"),
			"target":     strParam("任务归属目标（可选，默认上传地址）"),
			"shell_type": strParam("php / jsp / aspx，默认 php"),
			"password":   strParam("连接密码（可选，留空自动生成）"),
			"field_name": strParam("上传表单字段名，默认 file；留空时会从上传页自动探测 <input type=file> 的 name"),
			"file_name":  strParam("上传文件名（可选，默认按 shell_type 生成，例如 shell.php；落地路径依赖文件名的题必须显式指定）"),
			"extra": map[string]any{
				"type":                 "object",
				"additionalProperties": map[string]any{"type": "string"},
				"description":          "额外表单字段（如 {\"submit\":\"Submit\"}）；上传页的 submit/hidden 字段会自动探测并携带，显式给出的键优先",
			},
			"headers":      strArrayParam("附加请求头，形如 Cookie: a=1（可选；探测上传页与上传请求都会带上）"),
			"wait_seconds": map[string]any{"type": "integer", "description": "等待秒数，默认 120，最大 600"},
		}, "upload_url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.runDeepTool(ctx, in, db.DeepTaskWebshellInject)
		})
}

// webshellRegisterInput is the payload of the webshell_register tool.
type webshellRegisterInput struct {
	URL        string `json:"url"`
	ShellType  string `json:"shell_type"`
	Protocol   string `json:"protocol"`
	Password   string `json:"password"`
	Name       string `json:"name"`
	Target     string `json:"target"`
	UploadURL  string `json:"upload_url"`
	TaskID     int64  `json:"task_id"`
	Proxy      string `json:"proxy"`
	Verify     *bool  `json:"verify"`
	SessionID  int64  `json:"session_id"`
	DeployPath string `json:"deploy_path"`
	Note       string `json:"note"`
}

// toolWebshellRegister covers shells that reached the target without going
// through inject_webshell: a file the worker wrote itself, another exploit
// chain, or a shell already sitting on the box. Registration is what binds the
// shell to the task and the ledger, so without it those files stay invisible to
// evacuation.
func (s *Server) toolWebshellRegister() actool.CoreTool {
	return wrTool("webshell_register",
		"把目标上已存在的 webshell 登记为受管壳：封存密钥、写资源台账并绑定任务，之后才能 intranet_open_session 开会话，撤离时也才会被枚举清理。用于 inject_webshell 之外的投放途径（自己写的文件、其他漏洞链、发现既有壳）。默认加密 v2 协议并立即做一次存活验证。若该地址已登记过，本工具不会新增第二条记录：不带 deploy_path 时直接把已有那条返回给你（already_registered），带 session_id + deploy_path 时把正确载荷写上去并改写那条记录（id 不变、旧的受管资源台账按覆盖释放）。若目标上的文件不是精卫生成的载荷，v2 验证必然失败：此时给出 session_id + deploy_path，本工具会经该会话把正确的载荷写到该路径再登记（载荷与密钥不经过对话上下文）。legacy 明文口令壳无法自我删除，撤离只会列为残留并要求人工 rm 复核。",
		objSchema(map[string]any{
			"url":         strParam("webshell 访问地址（必填），例如 http://10.99.0.2/shell.php"),
			"shell_type":  strParam("php / jsp / aspx，默认 php"),
			"protocol":    strParam("v2（默认，密钥不出流量）或 legacy（旧版明文口令）"),
			"password":    strParam("legacy 协议必填的连接口令；v2 忽略"),
			"name":        strParam("显示名称（可选，默认 shell.<类型>）"),
			"target":      strParam("归属目标（可选，默认取 url）"),
			"upload_url":  strParam("投放该文件的接口或来源地址（可选，写入台账便于回溯）"),
			"task_id":     intranetIntParam("归属任务 ID（可选，任务上下文中自动带入；必须能取到，撤离按任务枚举 webshell）"),
			"session_id":  intranetIntParam("已有内网会话 ID（可选；与 deploy_path 一起使用时先写载荷再登记）"),
			"deploy_path": strParam("载荷应写入的目标路径（可选，须与 url 对应，例如 /var/www/html/shell.php；需 session_id）"),
			"proxy":       strParam("存活验证用的代理（可选，例如经隧道的 socks5://127.0.0.1:1080）"),
			"verify":      map[string]any{"type": "boolean", "description": "登记后立刻验证存活，默认 true"},
			"note":        strParam("备注（可选）"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a webshellRegisterInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数格式错误"), nil
			}
			shellURL := strings.TrimSpace(a.URL)
			if shellURL == "" {
				return actool.Errorf("url 必填"), nil
			}
			taskID := a.TaskID
			if taskID <= 0 {
				taskID = intranetCtxTaskID(ctx)
			}
			if taskID <= 0 {
				return actool.Errorf("task_id 必填：撤离按任务枚举 webshell，不绑定任务的登记永远不会被清理"), nil
			}
			pg, err := s.intranetToolPG()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if reason, allowed := shellAllowed(pg, shellURL); !allowed {
				return actool.Errorf("webshell 地址命中资产拦截规则，已拒绝：" + reason), nil
			}
			shellType := strings.ToLower(strings.TrimSpace(a.ShellType))
			switch shellType {
			case "jsp", "aspx":
			default:
				shellType = "php"
			}
			req := db.WebshellInput{
				Name:      displayOr(strings.TrimSpace(a.Name), "shell."+shellType),
				URL:       shellURL,
				ShellType: shellType,
				Protocol:  strings.TrimSpace(a.Protocol),
				Password:  a.Password,
				Target:    displayOr(strings.TrimSpace(a.Target), shellURL),
				Source:    "manual",
				TaskID:    &taskID,
				Note:      strings.TrimSpace(a.Note),
			}
			payload, badRequest, err := s.buildWebshellMaterial(&req)
			if err != nil {
				if badRequest {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Errorf("生成 webshell 载荷失败: " + err.Error()), nil
			}
			res := map[string]any{"protocol": payload.Protocol, "self_delete": payload.Protocol == scanner.ShellProtocolV2}
			deployPath := strings.TrimSpace(a.DeployPath)
			if deployPath != "" {
				sess, serr := s.intranetSession(pg, a.SessionID)
				if serr != nil {
					return actool.Errorf("deploy_path 需要可用的 session_id：" + serr.Error()), nil
				}
				out, uerr := s.intranetUpload(ctx, pg, sess, deployPath, []byte(payload.Content))
				if uerr != nil || out.IsError {
					msg := strings.TrimSpace(out.Output + out.Note)
					if uerr != nil {
						if msg == "" {
							msg = uerr.Error()
						} else {
							msg += "：" + uerr.Error()
						}
					}
					return actool.Errorf(fmt.Sprintf("写入载荷到 %s 失败: %s", deployPath, msg)), nil
				}
				res["deployed_to"] = deployPath
				res["deploy_session_id"] = sess.ID
				res["deploy_output"] = truncateText(strings.TrimSpace(out.Output), 1000)
			} else if a.SessionID > 0 {
				return actool.Errorf("session_id 需要与 deploy_path 一起使用"), nil
			}
			shell, err := s.storeManagedWebshell(pg, req, strings.TrimSpace(a.UploadURL), shellURL)
			if err != nil {
				var taken *webshellURLTaken
				if !errors.As(err, &taken) || taken.Existing == nil {
					return actool.Errorf("写入 webshell 记录失败: " + err.Error()), nil
				}
				if deployPath == "" {
					// Nothing was written to the target, so the record there still
					// describes the live payload. A second row would put a key on this
					// URL that no file answers to, and evacuation would then delete the
					// wrong one.
					out := map[string]any{
						"already_registered": true,
						"webshell_id":        taken.Existing.ID,
						"protocol":           taken.Existing.Protocol,
						"shell_type":         taken.Existing.ShellType,
						"status":             taken.Existing.Status,
						"payload_sha256":     taken.Existing.PayloadSHA256,
						"next_step": fmt.Sprintf("该地址已登记为壳 #%d，直接用它的 id 开内网会话；"+
							"要把目标上的文件换成精卫载荷，带上 session_id + deploy_path 重新调用本工具",
							taken.Existing.ID),
					}
					if taken.Existing.TaskID != nil {
						out["task_id"] = *taken.Existing.TaskID
					}
					return jsonResult(out)
				}
				// The payload was just written over that path, so the old record now
				// describes a file that is gone: re-point it instead of adding a row.
				shell, err = s.reclaimRegisteredWebshell(pg, taken.Existing, req, strings.TrimSpace(a.UploadURL))
				if err != nil {
					return actool.Errorf("改写既有登记失败: " + err.Error()), nil
				}
				res["superseded_webshell_id"] = taken.Existing.ID
				res["superseded_payload_sha256"] = taken.Existing.PayloadSHA256
			}
			res["webshell_id"] = shell.ID
			res["task_id"] = taskID
			res["payload_sha256"] = shell.PayloadSHA256
			res["ledger"] = true
			if a.Verify != nil && !*a.Verify {
				res["verified"] = false
				res["next_step"] = "未做存活验证；开会话或撤离前先确认该地址可用"
				return jsonResult(res)
			}
			client := scanner.NewDeepClientWithProxy(15*time.Second, strings.TrimSpace(a.Proxy))
			alive, note := scanner.CheckShellAlive(ctx, client, shellURL, payload)
			status := "unknown"
			if alive {
				status = "alive"
			}
			if err := pg.UpdateWebshellState(shell.ID, status, "", truncateText(note, 2000)); err != nil {
				res["state_error"] = err.Error()
			}
			res["verified"] = true
			res["alive"] = alive
			res["note"] = note
			if alive {
				res["next_step"] = "已受管，可用 intranet_open_session(webshell_id) 开内网会话"
			} else if deployPath != "" {
				res["next_step"] = "载荷已写入但地址无应答：核对 url 与 deploy_path 是否指向同一文件、Web 根目录与文件权限"
			} else {
				res["next_step"] = fmt.Sprintf("目标上的文件没有按 %s 协议应答：带上 session_id + deploy_path 重新调用本工具，由平台把正确载荷写入目标；不要对同一地址反复登记", payload.Protocol)
			}
			return jsonResult(res)
		})
}

func (s *Server) toolGetDeepTask() actool.CoreTool {
	return roTool("get_deep_task",
		"查询深度任务（验证/利用/WAF/Webshell）的状态、摘要与证据。当之前的工具等待超时或任务仍在队列时使用。",
		objSchema(map[string]any{
			"task_id": map[string]any{"type": "integer", "description": "深度任务 ID"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a deepToolInput
			_ = json.Unmarshal(in, &a)
			if a.TaskID <= 0 {
				return actool.Errorf("task_id 必填"), nil
			}
			return s.deepTaskToolResult(a.TaskID, false)
		})
}

func (s *Server) runDeepTool(ctx context.Context, in json.RawMessage, kind string) (actool.Result, error) {
	var a deepToolInput
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("参数格式错误"), nil
	}
	wait := a.WaitSeconds
	if wait <= 0 {
		wait = 180
	}
	if wait < 10 {
		wait = 10
	}
	if wait > 600 {
		wait = 600
	}
	params := map[string]any{"source": "llm"}
	target := strings.TrimSpace(a.Target)
	switch kind {
	case db.DeepTaskVerify, db.DeepTaskExploit:
		if target == "" {
			return actool.Errorf("target 必填"), nil
		}
		if len(a.TemplateIDs) > 0 {
			params["matched_template_ids"] = a.TemplateIDs
		}
		if len(a.POCIDs) > 0 {
			params["template_ids"] = a.POCIDs
		}
		if len(a.FindingIDs) > 0 {
			params["finding_ids"] = a.FindingIDs
		}
		if a.Repeats > 0 {
			params["repeats"] = a.Repeats
		}
		params["java_chains"] = displayOr(strings.TrimSpace(a.JavaChains), "auto")
		params["java_cmd"] = displayOr(strings.TrimSpace(a.JavaCmd), "id")
		if kind == db.DeepTaskExploit {
			writeFinding := true
			if a.WriteFind != nil {
				writeFinding = *a.WriteFind
			}
			params["write_finding"] = writeFinding
		}
	case db.DeepTaskSQLiProbe, db.DeepTaskXSSProbe:
		if a.WaitSeconds <= 0 {
			wait = 300
		}
		pts := a.probePoints()
		if target == "" && len(pts) > 0 {
			target = stringFromMap(pts[0], "url")
		}
		if target == "" {
			return actool.Errorf("请提供 urls、points 或 target"), nil
		}
		if len(pts) > 0 {
			params["points"] = pts
		}
		if c := strings.TrimSpace(a.Cookie); c != "" {
			params["cookie"] = c
		}
		if hs := cleanArgList(a.Headers, 16); len(hs) > 0 {
			params["headers"] = hs
		}
		if n := clampToolInt(a.MaxPoint, 1, 50); n > 0 {
			params["max_points"] = n
		}
		if len(a.FindingIDs) > 0 {
			params["finding_ids"] = a.FindingIDs
		}
		if kind == db.DeepTaskSQLiProbe {
			if l := clampToolInt(a.Level, 1, 3); l > 0 {
				params["level"] = l
			}
			if rk := clampToolInt(a.Risk, 1, 2); rk > 0 {
				params["risk"] = rk
			}
			if t := strings.TrimSpace(a.Techniques); t != "" {
				params["techniques"] = t
			}
			if d := strings.TrimSpace(a.DBMS); d != "" {
				params["dbms"] = d
			}
		} else {
			if w := clampToolInt(a.Workers, 1, 20); w > 0 {
				params["workers"] = w
			}
			if rl := clampToolInt(a.RateLimit, 1, 200); rl > 0 {
				params["rate_limit"] = rl
			}
			params["stored"] = a.Stored
			if u := strings.TrimSpace(a.StoredURL); u != "" {
				params["stored_url"] = u
			}
		}
	case db.DeepTaskLogicProbe:
		if a.WaitSeconds <= 0 {
			wait = 300
		}
		pts := a.probePoints()
		if target == "" && len(pts) > 0 {
			target = stringFromMap(pts[0], "url")
		}
		if target == "" {
			return actool.Errorf("请提供 urls、points 或 target"), nil
		}
		// 逐点带上会话 Cookie（越权对照需要）
		if c := strings.TrimSpace(a.Cookie); c != "" {
			for _, p := range pts {
				p["cookie"] = c
			}
			params["cookie"] = c
		}
		if len(pts) > 0 {
			params["points"] = pts
		}
		if c := strings.TrimSpace(a.LowPrivCookie); c != "" {
			params["low_priv_cookie"] = c
		}
		if c := strings.TrimSpace(a.HighPrivCookie); c != "" {
			params["high_priv_cookie"] = c
		}
		allowUpload := true
		if a.AllowUpload != nil {
			allowUpload = *a.AllowUpload
		}
		params["allow_upload"] = allowUpload
		if n := clampToolInt(a.Concurrency, 1, 16); n > 0 {
			params["concurrency"] = n
		}
		if n := clampToolInt(a.MaxPoint, 1, 200); n > 0 {
			params["max_points"] = n
		}
	case db.DeepTaskWAFBypass:
		if target == "" {
			return actool.Errorf("target 必填"), nil
		}
		params["base_url"] = target
		if p := strings.TrimSpace(a.Path); p != "" {
			params["path"] = p
		}
		if p := strings.TrimSpace(a.Param); p != "" {
			params["param"] = p
		}
		if p := strings.TrimSpace(a.Payload); p != "" {
			params["payload"] = p
		}
		if len(a.Keywords) > 0 {
			params["keywords"] = a.Keywords
		}
	case db.DeepTaskRCE:
		if target == "" {
			return actool.Errorf("target 必填"), nil
		}
		level := a.RCELevel
		if level == 0 { // 0 = 未传，取默认第 1 级
			level = 1
		}
		// 阶梯参数写进 deep task 的 params，入队前交 guard.RCEGate 代码闸门裁决；
		// 执行侧 runVerifyRCE 还会用同一纯函数复核一次，防止排队期间被改参绕过。
		params["rce_level"] = level
		params["rce_achieved"] = a.RCEAchieved
		params["rce_callback"] = rceSwitch(a.RCECallback)
		params["rce_harmless"] = rceSwitch(a.RCEHarmless)
		params["rce_read"] = rceSwitch(a.RCERead)
		params["rce_write"] = rceSwitch(a.RCEWrite)
	case db.DeepTaskWebshellInject:
		upload := strings.TrimSpace(a.UploadURL)
		if upload == "" {
			return actool.Errorf("upload_url 必填"), nil
		}
		if target == "" {
			target = upload
		}
		shellType := strings.ToLower(strings.TrimSpace(a.ShellType))
		if shellType == "" {
			shellType = "php"
		}
		password := strings.TrimSpace(a.Password)
		if password == "" {
			password = randomShellPassword()
		}
		params["upload_url"] = upload
		params["land_url"] = strings.TrimSpace(a.LandURL)
		params["shell_type"] = shellType
		params["password"] = password
		params["field_name"] = displayOr(strings.TrimSpace(a.FieldName), "file")
		if fileName := strings.TrimSpace(a.FileName); fileName != "" {
			params["file_name"] = fileName
		}
		if extra := cleanExtraFields(a.Extra); len(extra) > 0 {
			params["extra"] = extra
		}
		if hs := headerLinesToMap(a.Headers); len(hs) > 0 {
			params["headers"] = hs
		}
	default:
		return actool.Errorf("未知的深度任务类型"), nil
	}

	// RCE 阶梯的代码闸门：入队前裁决级别。ask 复用 intercept 的 HandleAsk/Decide
	// 人工审批链路，跳级被拒会落审批记录；sidecar 提示词自律不参与裁决。
	if kind == db.DeepTaskRCE {
		var gate *guard.RCEGate
		if s.m != nil && s.m.interceptor != nil {
			gate = guard.NewRCEGate(s.m.interceptor)
		} else {
			gate = guard.NewRCEGate(nil) // 无拦截器时跳级一律不放行
		}
		gctx := intercept.WithCall(ctx, "verify_rce", in)
		res := gate.Evaluate(gctx, intercept.ConvIDFromContext(gctx), "verify_rce", params, in)
		if !res.Allowed {
			return actool.Errorf("RCE 验证阶梯未放行：" + res.Reason), nil
		}
		params["rce_achieved"] = res.Achieved // 把放行后的新已达级别写回任务，供后续逐级推进
	}

	name := deepTaskLabel(kind) + " · " + target
	task, err := s.queueDeepToolTask(db.DeepTaskInput{
		Name:    name,
		Kind:    kind,
		Target:  target,
		Params:  params,
		AutoRun: false,
	})
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if a.QueueOnly {
		return actool.Text(queuedProbeNote(kind, task.ID, a)), nil
	}
	finished := s.waitDeepTask(ctx, task.ID, time.Duration(wait)*time.Second)
	return s.deepTaskToolResult(task.ID, !finished)
}

// queuedProbeNote is the queue_only answer: the specialized tool runs in the
// background and its verdict lands on the linked findings when it finishes, so an
// agent under a wall-clock deadline still gets sqlmap/dalfox coverage instead of
// abandoning the verifier because waiting would eat its remaining turns. Pointing
// out a missing link here is cheaper than letting the probe prove an injection
// that nothing reads (see probeWriteBackNote).
func queuedProbeNote(kind string, id int64, a deepToolInput) string {
	note := fmt.Sprintf("已排队：%s（深度任务 #%d），本次调用不等待结果。工具跑完后结论与原始报文会自动写入该任务记录；进度用 get_deep_task(task_id=%d) 查看。同一批注入点不要重复排队。",
		deepTaskLabel(kind), id, id)
	if kind != db.DeepTaskSQLiProbe && kind != db.DeepTaskXSSProbe {
		return note
	}
	linked := len(a.FindingIDs) > 0
	for _, p := range a.Points {
		if len(p.FindingIDs) > 0 {
			linked = true
		}
	}
	if !linked {
		note += "注意：本次没有传 finding_ids，工具结论不会回写到任何发现——请在这批注入点各自 report_finding 之后，用 finding_ids=<发现 ID> 复跑，或在排队前先登记发现。"
	}
	return note
}

// probeWriteBackNote catches the case where a specialized verifier proved an
// injection but nothing in the platform changed: with no finding linked and none
// written, the verdict only lives in the deep task's own records, so the report
// and the finding list keep whatever the POC asserted. The agent is told to re-run
// with finding_ids or register the proved packets itself.
func probeWriteBackNote(task *db.DeepTask) string {
	if task.Kind != db.DeepTaskSQLiProbe && task.Kind != db.DeepTaskXSSProbe {
		return ""
	}
	if intParam(task.Summary, "confirmed", 0) <= 0 || intParam(task.Summary, "findings_confirmed", 0) > 0 {
		return ""
	}
	if boolParam(task.Params, "write_finding") {
		return ""
	}
	return "工具确认了注入点，但本次没有任何发现被回写：既没传 finding_ids，也没有可关联的模板发现，结论只留在深度任务记录里。请用 finding_ids=<已有发现 ID> 重新调用本工具，或先 report_finding 登记该注入点（PoC 用工具证明报文）再复测。"
}

// probePoints normalises the tool's urls/points args into the point list the
// deep task stores, so an agent can describe a POST injection as well as a GET
// one. Top-level params and finding ids fill in any point that left them out.
func (a deepToolInput) probePoints() []map[string]any {
	pts := []map[string]any{}
	seen := map[string]bool{}
	add := func(rawURL, method, body, templateID string, names []string, ids []int64) {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" || seen[rawURL] {
			return
		}
		seen[rawURL] = true
		if method == "" {
			method = "GET"
		}
		item := map[string]any{
			"url":         rawURL,
			"method":      strings.ToUpper(method),
			"template_id": strings.TrimSpace(templateID),
			"source":      "llm",
		}
		if body != "" {
			item["data"] = body
		}
		if len(names) > 0 {
			item["params"] = names
		}
		if len(ids) > 0 {
			item["finding_ids"] = ids
		}
		pts = append(pts, item)
	}
	for _, p := range a.Points {
		names := cleanArgList(p.Params, 10)
		if len(names) == 0 {
			names = cleanArgList(a.Params, 10)
		}
		ids := p.FindingIDs
		if len(ids) == 0 {
			ids = a.FindingIDs
		}
		add(p.URL, p.Method, p.Data, p.TemplateID, names, ids)
	}
	for _, u := range a.URLs {
		add(u, "", "", "", cleanArgList(a.Params, 10), a.FindingIDs)
	}
	if len(pts) > maxLLMProbePoints {
		pts = pts[:maxLLMProbePoints]
	}
	return pts
}

const maxLLMProbePoints = 20

func cleanArgList(items []string, max int) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || strings.ContainsAny(item, "\r\n") || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
		if len(out) >= max {
			break
		}
	}
	return out
}

// cleanExtraFields keeps agent-supplied upload form fields bounded and sane:
// empty names/control characters are dropped, and oversized values are cut so
// one tool call cannot stuff megabytes into the multipart body.
func cleanExtraFields(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		k = strings.TrimSpace(k)
		if k == "" || len(k) > 128 || strings.ContainsAny(k, "\r\n\x00") {
			continue
		}
		if len(v) > 8<<10 {
			v = v[:8<<10]
		}
		if strings.ContainsRune(v, 0) {
			v = strings.ReplaceAll(v, "\x00", "")
		}
		out[k] = v
		if len(out) >= 32 {
			break
		}
	}
	return out
}

// headerLinesToMap converts "Name: value" lines into the header map the
// webshell-inject task expects (probe and upload share it).
func headerLinesToMap(items []string) map[string]string {
	out := map[string]string{}
	for _, line := range cleanArgList(items, 16) {
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			continue
		}
		out[name] = strings.TrimSpace(value)
	}
	return out
}

// clampToolInt bounds an agent-supplied value; non-positive means "not given".
func clampToolInt(value, min, max int) int {
	if value <= 0 {
		return 0
	}
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

// queueDeepToolTask applies the same asset blocklist as the HTTP API before
// queueing a task for the deep manager.
func (s *Server) queueDeepToolTask(req db.DeepTaskInput) (*db.DeepTask, error) {
	pg := s.m.pg
	if pg == nil {
		return nil, errors.New("数据库未初始化")
	}
	if req.Params == nil {
		req.Params = map[string]any{}
	}
	rules, err := pg.ListAssetInterceptRules()
	if err != nil {
		return nil, errors.New("加载资产拦截规则失败: " + err.Error())
	}
	probe := &deepRun{s: s, pg: pg, task: &db.DeepTask{Kind: req.Kind, Target: req.Target, Params: req.Params}}
	if reason, blocked := scanTargetBlockReason(rules, probe.targets()); blocked {
		return nil, errors.New("目标命中资产拦截规则，已拒绝执行：" + reason)
	}
	task, err := pg.CreateDeepTask(req)
	if err != nil {
		return nil, err
	}
	if s.deepMgr != nil {
		s.deepMgr.wakeup()
	}
	return task, nil
}

// waitDeepTask polls until the task reaches a terminal state or the deadline
// expires. Cancellation returns false but leaves the task running.
func (s *Server) waitDeepTask(ctx context.Context, id int64, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if task, err := s.m.pg.GetDeepTask(id); err == nil {
			switch task.Status {
			case "done", "failed", "canceled":
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func (s *Server) deepTaskToolResult(id int64, timedOut bool) (actool.Result, error) {
	task, err := s.m.pg.GetDeepTask(id)
	if err != nil {
		return actool.Errorf("读取任务失败: " + err.Error()), nil
	}
	task.Log = ""
	out := map[string]any{"task": task}
	if timedOut {
		out["timed_out"] = true
		out["note"] = "任务仍在队列或执行中，可稍后用 get_deep_task 查询"
	}
	if records, err := s.m.pg.ListExploitRecords(id); err == nil {
		brief := make([]map[string]any, 0, len(records))
		review := 0
		for i, rec := range records {
			if i >= 50 {
				break
			}
			if rec.Verdict == "needs_review" {
				review++
			}
			item := map[string]any{
				"template_id": rec.TemplateID,
				"name":        rec.Name,
				"severity":    rec.Severity,
				"target":      rec.Target,
				"verdict":     rec.Verdict,
				"evidence":    truncateText(rec.Evidence, 600),
			}
			if rec.StatusCode != nil {
				item["status_code"] = *rec.StatusCode
			}
			if rec.Curl != "" {
				item["curl"] = rec.Curl
			}
			brief = append(brief, item)
		}
		out["records"] = brief
		if review > 0 {
			out["needs_review"] = review
			out["review_note"] = "部分命中证据不足。请按记录 evidence 中的复核清单补一次差分/对照验证后再下结论；不要仅凭状态码或通用关键词判定漏洞存在。"
		}
	}
	if note := probeWriteBackNote(task); note != "" {
		out["write_back_note"] = note
	}
	if results, err := s.m.pg.ListWAFBypassResults(id); err == nil {
		brief := make([]map[string]any, 0, len(results))
		for i, res := range results {
			if i >= 50 {
				break
			}
			brief = append(brief, map[string]any{
				"target":    res.Target,
				"vendor":    res.WAFVendor,
				"variant":   res.Variant,
				"verdict":   res.Verdict,
				"status":    res.StatusCode,
				"note":      res.Note,
				"resp_size": res.RespLength,
			})
		}
		out["waf_results"] = brief
	}
	if task.Kind == db.DeepTaskWebshellInject {
		switch v := task.Summary["webshell_id"].(type) {
		case float64:
			if v > 0 {
				out["webshell_id"] = int64(v)
			}
		case int64:
			if v > 0 {
				out["webshell_id"] = v
			}
		}
	}
	return jsonResult(out)
}

// deepToolBindings are the agents that receive the deep capabilities by
// default. Skill-gated MCP tools use the same set.
var deepToolBindings = []string{"auto", "pentest", "worker"}

func (s *Server) seedDeepTools() {
	bindings, _ := json.Marshal(deepToolBindings)
	for _, t := range s.deepTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			// seeding is best-effort; the tool still works if no row exists
			continue
		}
	}
}
