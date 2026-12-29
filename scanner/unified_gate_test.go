package scanner

import (
	"strings"
	"testing"
)

// ---- 统一闸门（fix25）回归 ----

// 规则 A：HTTP 200 + 拒绝信封必须丢弃。
// 生产复现 #3013：www.zjjhdh.com:8180/data/mysql_error_trace.inc 返回
// {"msg":"请求访问：/data/mysql_error_trace.inc，认证失败，无法访问系统资源","code":401}
func TestUnifiedGate_DropsDenyEnvelope(t *testing.T) {
	f := LogicFinding{
		Kind:     "runtime_log_disclosure",
		URL:      "http://www.zjjhdh.com:8180/data/mysql_error_trace.inc",
		Title:    "运行/错误日志未授权泄露",
		Detail:   "运行日志/SQL 错误回溯/文件操作日志匿名可读。",
		Severity: "high",
		Response: "HTTP 200\nContent-Type: application/json\n\n" +
			`{"msg":"请求访问：/data/mysql_error_trace.inc，认证失败，无法访问系统资源","code":401}`,
	}
	got := filterUnprovenFindings([]LogicFinding{f}, func(string, ...any) {})
	if len(got) != 0 {
		t.Fatalf("拒绝信封应被丢弃，实得 %d 条", len(got))
	}
}

// 规则 A 的例外：差分型探测器不能被一刀切。
func TestUnifiedGate_KeepsDifferentialKinds(t *testing.T) {
	for _, kind := range []string{
		"user_enumeration", "account_lockout_bypass", "captcha_bypass",
		"default_credential", "session_fixation", "cors_misconfiguration",
		"oauth_callback_bypass", "password_reset_manipulation",
	} {
		f := LogicFinding{
			Kind:     kind,
			URL:      "http://example.test/login",
			Detail:   "差分判定成立",
			Response: "HTTP 200\n\n{\"code\":401,\"msg\":\"密码错误\"}",
		}
		got := filterUnprovenFindings([]LogicFinding{f}, func(string, ...any) {})
		if len(got) != 1 {
			t.Errorf("差分型 %s 被误杀，应保留", kind)
		}
	}
}

// 规则 B：剥掉回显路径后，detail 引用的证据不在响应里 → 丢弃。
func TestUnifiedGate_DropsEchoOnlyEvidence(t *testing.T) {
	f := LogicFinding{
		Kind:   "runtime_log_disclosure",
		URL:    "http://honey.test/data/mysql_error_trace.inc",
		Detail: "内部路径：/data/mysql_error_trace.inc。",
		Response: "HTTP 200\nContent-Type: text/plain\n\n" +
			"Yep, I totally found the page: http://honey.test/data/mysql_error_trace.inc",
	}
	got := filterUnprovenFindings([]LogicFinding{f}, func(string, ...any) {})
	if len(got) != 0 {
		t.Fatalf("纯回显证据应被丢弃，实得 %d 条", len(got))
	}
}

// 真实漏洞不能被闸门误杀。
func TestUnifiedGate_KeepsRealFinding(t *testing.T) {
	f := LogicFinding{
		Kind:   "actuator_exposure",
		URL:    "http://real.test/actuator/configprops",
		Detail: "Spring Boot Actuator 匿名可读。数据库连接串：jdbc:mysql://10.0.0.5:3306/app。",
		Response: "HTTP 200\nContent-Type: application/json\n\n" +
			`{"activeProfiles":["prod"],"propertySources":[{"properties":{"spring.datasource.url":{"value":"jdbc:mysql://10.0.0.5:3306/app"}}}]}`,
	}
	got := filterUnprovenFindings([]LogicFinding{f}, func(string, ...any) {})
	if len(got) != 1 {
		t.Fatalf("真实漏洞被误杀，应保留 1 条，实得 %d 条", len(got))
	}
}

// stripEchoedRequestDeep 必须能剥掉单独回显的 path（fix23 漏掉的场景）。
func TestStripEchoedRequestDeep(t *testing.T) {
	body := `{"msg":"请求访问：/data/mysql_error_trace.inc，认证失败","code":401}`
	out := stripEchoedRequestDeep(body, "http://www.zjjhdh.com:8180/data/mysql_error_trace.inc")
	if strings.Contains(out, "mysql_error_trace") {
		t.Errorf("路径片段未被剥掉：%s", out)
	}
	if !strings.Contains(out, "认证失败") {
		t.Errorf("不应剥掉无关内容：%s", out)
	}
}

// responseBodyOf 必须正确取出 body。
func TestResponseBodyOf(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"HTTP 200\nA: b\n\nBODY", "BODY"},
		{"HTTP 200\nA: b", "HTTP 200\nA: b"},
		{"", ""},
	}
	for _, c := range cases {
		if got := responseBodyOf(c.in); got != c.want {
			t.Errorf("responseBodyOf(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 空输入不能 panic。
func TestUnifiedGate_EmptyInput(t *testing.T) {
	if got := filterUnprovenFindings(nil, func(string, ...any) {}); got != nil {
		t.Errorf("nil 输入应返回 nil，实得 %v", got)
	}
	if got := filterUnprovenFindings([]LogicFinding{}, func(string, ...any) {}); len(got) != 0 {
		t.Errorf("空切片应返回空，实得 %d 条", len(got))
	}
}

// 规则 B 收窄后：detail 引用请求路径本身不能被误杀。
// 真实越权判定的 detail 常写「路径：/api/admin/users」，而路径正是被剥掉的东西。
func TestUnifiedGate_KeepsWhenDetailQuotesPath(t *testing.T) {
	f := LogicFinding{
		Kind:   "vertical_privilege",
		URL:    "http://real.test/api/admin/users",
		Detail: "低权会话访问高权接口拿到全量用户数据。路径：/api/admin/users。",
		Response: "HTTP 200\nContent-Type: application/json\n\n" +
			`{"id":0,"username":"admin","phone":"13800000000","balance":99999,"userList":[{"id":1,"username":"a"}]}`,
	}
	got := filterUnprovenFindings([]LogicFinding{f}, func(string, ...any) {})
	if len(got) != 1 {
		t.Fatalf("detail 引用路径本身被误杀，应保留 1 条，实得 %d 条", len(got))
	}
}

// 规则 B：证据完全来自回显（引用值在原始响应有、剥离后没有）才丢。
func TestUnifiedGate_DropsWhenAllEvidenceFromEcho(t *testing.T) {
	f := LogicFinding{
		Kind:   "runtime_log_disclosure",
		URL:    "http://honey.test/data/mysql_error_trace.inc",
		Detail: "内部路径：/data/mysql_error_trace.inc。",
		Response: "HTTP 200\nContent-Type: text/plain\n\n" +
			"Yep, I totally found the page: http://honey.test/data/mysql_error_trace.inc",
	}
	got := filterUnprovenFindings([]LogicFinding{f}, func(string, ...any) {})
	if len(got) != 0 {
		t.Fatalf("证据完全来自回显应丢弃，实得 %d 条", len(got))
	}
}

// 规则 A 收窄后：带业务数据的 code:500 响应不能被丢。
// unauthorized_write 靠「业务错误而非鉴权错误」证明缺鉴权，已加白名单；
// 这里额外确认有数据字段时规则 A 不误杀。
func TestUnifiedGate_KeepsDenyEnvelopeWithData(t *testing.T) {
	f := LogicFinding{
		Kind:   "error_page_disclosure",
		URL:    "http://real.test/api/x",
		Detail: "错误页泄露内部信息。",
		Response: "HTTP 200\nContent-Type: application/json\n\n" +
			`{"code":500,"msg":"系统异常","data":{"username":"zhangsan","email":"zs@corp.cn"}}`,
	}
	got := filterUnprovenFindings([]LogicFinding{f}, func(string, ...any) {})
	if len(got) != 1 {
		t.Fatalf("带业务数据的响应被误杀，应保留 1 条，实得 %d 条", len(got))
	}
}
