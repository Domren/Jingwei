package report

import (
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
)

// 2026-12-01 云端真实缺陷回放基线（任务 #1/#2 的 72 条 finding）。
//
// 改动前：72 条 → 68 组（仅合 4 条）。根因有三：
//  1. report 侧另写了一份 deliveryClassKey，词表与 db 漂移——"访问控制绕过"
//     在 db 侧归 idor、在 report 侧归 unknown；
//  2. splitLegacyDedupeKey 用 SplitN(key,":",5)，但 host 段本身是 host:port，
//     端口被切断后混进 family；
//  3. normalizeFamily 给 chain:a+b 加了 "/" 前缀，collapseFamily 认不出 chain:。
//
// 改动后：72 条 → 58 组（合 14 条），且每组都经人工核对是同一根因。
// 本测试用最小夹具钉住最容易回归的几组，不依赖外部数据文件。
func TestMergeFindingsRealWorldBatches(t *testing.T) {
	base := time.Date(2026, 11, 27, 11, 0, 0, 0, time.UTC)
	at := func(min int) time.Time { return base.Add(time.Duration(min) * time.Minute) }

	// 夹具里的 key 全部取自云端真实 dedupe_key（保留端口段与 chain: 族）。
	fs := []*db.DBFinding{
		// 同一"双斜杠绕过模块鉴权"，5 条上报被拆成 unknown/idor 两类 + chain 族。
		finding(48, "访问控制绕过（前置双斜杠路径归一化绕过模块鉴权）", "访问控制绕过（前置双斜杠…）", "high", "agent:1:unknown:360enterprise.renruihr.com:80:/sys", nil, at(0)),
		finding(42, "访问控制绕过/垂直越权（模块级鉴权）", "模块级鉴权(appCd=SYS)前导双斜杠绕过扩展至超管管理面", "high", "agent:1:idor:360enterprise.renruihr.com:80:/sys", nil, at(1)),
		finding(28, "访问控制绕过/垂直越权（模块级鉴权路径规范化绕过）", "访问控制绕过/垂直越权", "high", "agent:1:idor:360enterprise.renruihr.com:80:/sys/user", nil, at(2)),
		finding(27, "模块级鉴权（appCd=SYS 前缀拦截）被 // 路径规范化绕过", "低权账号越权读取全部用户数据及超管档案", "high", "agent:1:idor:360enterprise.renruihr.com:80:chain:login+portal", nil, at(3)),
		finding(43, "敏感信息泄露（口令明文）+ 访问控制绕过", "模块级鉴权 // 绕过读取邮件账号配置", "high", "agent:1:idor:360enterprise.renruihr.com:80:/sys", nil, at(4)),

		// 同一条存储型 XSS 的初报与补证：/sms vs chain:sms+sms。
		finding(31, "Stored XSS", "结算明细 confirmContractNo 存储型 XSS", "medium", "agent:2:xss:360supplier.renruihr.com:80:/sms", nil, at(5)),
		finding(35, "Stored XSS", "结算明细 confirmContractNo 存储型 XSS 补充证据", "medium", "agent:2:xss:360supplier.renruihr.com:80:chain:sms+sms", nil, at(6)),

		// 同一 Django DEBUG 泄露：两条 chain + 一条 /iclock/accounts。
		finding(7, "Django DEBUG 模式未关闭", "未认证访问任意错误路径回显完整 URLconf", "medium", "agent:2:info-disclosure:360supplier.renruihr.com:8088:chain:iclock+ipos", nil, at(7)),
		finding(8, "Django DEBUG 模式未认证 500 错误页", "泄露 traceback/绝对路径/框架版本", "medium", "agent:2:info-disclosure:360supplier.renruihr.com:8088:chain:iclock+release", nil, at(8)),
		finding(4, "未授权敏感信息泄露", "未登录触发 Django DEBUG 500 异常页", "medium", "agent:2:info-disclosure:360supplier.renruihr.com:8088:/iclock/accounts", nil, at(9)),

		// 不同根因，必须保持独立（防止过度合并丢洞）。
		finding(70, "越权IDOR/水平越权", "简历明文手机号接口缺对象级鉴权", "high", "agent:1:idor:360enterprise.renruihr.com:80:/rms/resume", nil, at(10)),
		finding(49, "SQL注入", "8088 /base/database_upgrade db_name 参数布尔盲注", "high", "agent:2:sqli:360supplier.renruihr.com:8088:/base", nil, at(11)),
	}

	groups := MergeFindingsForDelivery(fs)
	if len(groups) != 6 {
		t.Fatalf("12 条应合为 6 组（4+2+3 → 3 组，另 #27 与 2 条独立），实得 %d 组", len(groups))
	}

	// #27 刻意保持独立：它的 dedupe_key 族是 chain:login+portal，收敛到 /login，
	// 而同根因其余四条是 /sys。chain 起点不同说明证据链入口不同，保守不合并
	// 比强行合并丢洞更安全（开发手册附录C 的"宁可不合并"口径）。
	want := map[int64][]int64{
		48: {48, 42, 28, 43}, // 双斜杠绕过模块鉴权（4 条）
		31: {31, 35},         // confirmContractNo 存储型 XSS 初报+补证
		7:  {7, 8, 4},        // Django DEBUG 泄露
		27: {27},             // 同根因但证据链入口不同，独立
		70: {70},             // 独立
		49: {49},             // 独立
	}
	got := map[int64][]int64{}
	for _, g := range groups {
		for _, m := range g.Members {
			got[g.Primary.ID] = append(got[g.Primary.ID], m.ID)
		}
	}
	for primary, members := range want {
		gotMembers := got[primary]
		if len(gotMembers) != len(members) {
			t.Fatalf("代表 #%d 的组成员 = %v，期望 %v", primary, gotMembers, members)
		}
		for i := range members {
			if gotMembers[i] != members[i] {
				t.Fatalf("代表 #%d 的组成员 = %v，期望 %v", primary, gotMembers, members)
			}
		}
	}
}

// 词表必须只有一份：任何"访问控制绕过/鉴权"写法都要归 idor，
// 不能因为 report 侧另写一份词表而变成 unknown。
func TestFindingClassKeySharedByDelivery(t *testing.T) {
	cases := []struct{ class, name, want string }{
		{"访问控制绕过（前置双斜杠路径归一化绕过模块鉴权）", "访问控制绕过", "idor"},
		{"访问控制绕过/垂直越权（模块级鉴权）", "访问控制绕过/垂直越权", "idor"},
		{"未授权访问（CWE-306，视图级鉴权缺失）", "未授权写入服务商配置", "idor"},
		{"", "Django DEBUG 模式未关闭", "error-leak"},
		{"", "会话固定", "session"},
		{"", "账号枚举", "user-enumeration"},
		{"", "业务逻辑/金额数值篡改", "business-logic"},
	}
	for _, tc := range cases {
		if got := db.FindingClassKey(tc.class, tc.name); got != tc.want {
			t.Fatalf("FindingClassKey(%q,%q)=%q want %q", tc.class, tc.name, got, tc.want)
		}
	}
}
