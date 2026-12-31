package server

// logickind_fix26.go —— 逻辑漏洞口径白名单。
//
// 背景：scanner 的 LogicProbe 流水线把「真正的逻辑漏洞探测器」与「信息收集/配置检查探测器」
// 混在一起跑，原实现统一用 "logic-" + Kind 落库，导致 logic_probe 专项名不副实。
// 生产核验（703 条 logic-* findings 逐条比对原始响应）结果：
//
//	配置加固类 115 条（缺安全响应头 104 / Cookie 缺标志 9 / 目录浏览 1 / Actuator 1）
//	信息泄露与未授权暴露类 47 条（API 文档 34 / 敏感文件 4 / 错误页 3 / 对象存储 3 / 日志 2 / SOAP 1）
//	真正的逻辑漏洞 1 条
//
// 这里按「漏洞性质」把每个 Kind 映射到对应口径前缀，只有权限判定 / 认证流程 /
// 业务规则被绕过才算逻辑漏洞。未登记的 Kind 一律落 other-，防止以后新增类别
// 悄悄污染逻辑漏洞口径。
//
// 实现上刻意使用 Kind 字符串字面量而非 scanner.LogicXxx 常量：定制补丁独有的类别
// （missing_security_headers / session_fixation / race_condition 等）在不同版本的
// scanner 包里常量名不一致，引用常量会导致编译失败。

// logicKindPrefix 返回某个 Kind 应使用的口径前缀。
func logicKindPrefix(kind string) string {
	if p, ok := logicKindCategory[kind]; ok {
		return p
	}
	return "other-"
}

// logicTemplateID 返回落库用的 templateID（前缀 + Kind）。
func logicTemplateID(kind string) string {
	return logicKindPrefix(kind) + kind
}

// logicKindIsLogic 判断某个 Kind 是否属于逻辑漏洞口径。
func logicKindIsLogic(kind string) bool {
	return logicKindPrefix(kind) == "logic-"
}

// logicKindName 返回不带尾部横杠的口径名，用于 scan_task_results.Type 这类自由字符串字段。
func logicKindName(kind string) string {
	p := logicKindPrefix(kind)
	return p[:len(p)-1]
}

// logicKindLabel 返回口径的中文标签，用于 summary / 报告来源描述。
func logicKindLabel(kind string) string {
	switch logicKindPrefix(kind) {
	case "logic-":
		return "逻辑漏洞"
	case "exposure-":
		return "信息泄露"
	case "misconfig-":
		return "配置加固"
	case "injection-":
		return "注入/文件"
	case "input_validation-":
		return "输入校验"
	case "credential-":
		return "凭据口令"
	case "design-":
		return "业务设计"
	default:
		return "其他"
	}
}

// logicKindCategory 是 Kind -> 口径前缀的映射表。
//
// 口径定义：
//
//	logic-            权限判定 / 认证流程 / 业务规则被绕过
//	exposure-         信息泄露、组件与服务未授权暴露
//	misconfig-        配置加固项（不算漏洞，算加固建议）
//	injection-        注入 / 文件类
//	input_validation- 输入校验缺陷
//	credential-       凭据与口令问题
//	design-           业务设计选择（不算漏洞）
//	other-            未登记（兜底，不进逻辑口径）
var logicKindCategory = map[string]string{
	// ---- logic-：权限判定 / 认证流程 / 业务规则被绕过 ----
	"unauthorized_access":         "logic-", // 未授权访问
	"api_unauthorized_call":       "logic-", // API 契约只读接口未授权调用（实证数据）
	"idor":                        "logic-", // 水平越权（探测器已停用）
	"vertical_privilege":          "logic-", // 垂直越权（探测器已停用）
	"auth_bypass":                 "logic-", // 认证绕过
	"broken_auth":                 "logic-", // 未授权令牌获取 / 任意用户登录
	"identity_forgery":            "logic-", // 身份伪造
	"captcha_type_confusion":      "logic-", // 验证码类型混淆
	"captcha_client_cookie":       "logic-", // 验证码下发到客户端 Cookie
	"captcha_bypass":              "logic-", // 验证码绕过
	"static_cookie_bypass":        "logic-", // 静态 Cookie 绕过
	"oauth_callback_bypass":       "logic-", // OAuth 回调未校验 code/state
	"password_change_no_old":      "logic-", // 改密不校验旧密码
	"password_reset_manipulation": "logic-", // 密码重置流程操纵
	"arbitrary_account_creation":  "logic-", // 任意账号创建
	"unauthorized_write":          "logic-", // 未授权写接口
	"unauthorized_upload":         "logic-", // 未授权文件上传
	"unauthorized_sql_interface":  "logic-", // 未授权任意 SQL 执行接口
	"csrf_missing_protection":     "logic-", // CSRF 缺失
	"jwt_vulnerability":           "logic-", // JWT 缺陷
	"session_fixation":            "logic-", // 会话固定
	"mass_assignment":             "logic-", // 批量赋值提权
	"account_lockout_bypass":      "logic-", // 账号锁定绕过
	"payment_logic_bypass":        "logic-", // 支付逻辑绕过
	"race_condition":              "logic-", // 并发竞态
	"sign_bypass":                 "logic-", // 签名绕过
	"xff_access_bypass":           "logic-", // 伪造 XFF 绕过来源限制

	// ---- exposure-：信息泄露、组件与服务未授权暴露 ----
	"api_docs_exposure":        "exposure-", // Swagger/OpenAPI 文档未授权可读
	"sensitive_file":           "exposure-", // phpinfo / web.config / composer.json
	"runtime_log_disclosure":   "exposure-", // 运行日志 / 文件操作记录
	"error_page_disclosure":    "exposure-", // 错误页泄露堆栈与绝对路径
	"source_code_disclosure":   "exposure-", // 源码 / 连接串泄露
	"backup_file_exposure":     "exposure-", // 备份压缩包 / SQL 转储
	"hardcoded_secret":         "exposure-", // 响应中硬编码密钥
	"js_hardcoded_key":         "exposure-", // JS 里硬编码密钥
	"credential_leak":          "exposure-", // 响应明文回显 password
	"info_leak":                "exposure-", // 通用敏感信息泄露
	"object_storage_anonymous": "exposure-", // 对象存储桶匿名列举
	"soap_service_exposure":    "exposure-", // WSDL 匿名可读
	"actuator_exposure":        "exposure-", // Spring Actuator / Druid
	"directory_listing":        "exposure-", // 目录浏览
	"seo_spam_defacement":      "exposure-", // 暗链 / 内容篡改
	"webshell_backdoor":        "exposure-", // WebShell 后门
	"user_enumeration":         "exposure-", // 账号枚举（认证流程的信息泄露）

	// ---- misconfig-：配置加固项 ----
	"missing_security_headers": "misconfig-", // 缺 CSP/HSTS/X-Frame-Options
	"cookie_security_missing":  "misconfig-", // Cookie 缺 HttpOnly/Secure
	"cors_misconfiguration":    "misconfig-", // CORS 配置错误
	"captcha_weakness":         "misconfig-", // 验证码强度不足

	// ---- injection-：注入 / 文件类 ----
	"local_file_inclusion":   "injection-", // 本地文件包含
	"arbitrary_file_read":    "injection-", // 任意文件读取
	"ssrf":                   "injection-", // 服务端请求伪造
	"sql_injection":          "injection-", // 由运行日志 SQL 线索串联确认的 SQL 注入
	"sql_statement_exposure": "exposure-",  // 运行日志暴露 SQL 语句/表名（未确认注入，敏感信息标注）

	// ---- input_validation-：输入校验缺陷 ----
	"open_redirect": "input_validation-", // 开放重定向

	// ---- credential-：凭据与口令问题 ----
	"default_credential": "credential-", // 默认口令
	"credential_login":   "credential-", // 泄露凭据登录

	// ---- design-：业务设计选择，不算漏洞 ----
	"open_registration": "design-", // 开放注册
}
