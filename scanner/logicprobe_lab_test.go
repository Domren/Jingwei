package scanner

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLogicProbeLab 端到端验证：对本地多行业靶场（JW_LOGIC_LAB=http://127.0.0.1:8090）
// 跑 LogicProbe，确认五类逻辑漏洞都能被全自动检出。未设环境变量则跳过。
func TestLogicProbeLab(t *testing.T) {
	base := os.Getenv("JW_LOGIC_LAB")
	if base == "" {
		t.Skip("未设 JW_LOGIC_LAB，跳过靶场实测")
	}
	base = strings.TrimRight(base, "/")
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// 取普通会话与低权会话（只取 LABSESSION 单条 Cookie，避免拼接非法字节）
	getCookie := func(path string) string {
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("登录失败 %s: %v", path, err)
		}
		defer resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == "LABSESSION" {
				return c.Name + "=" + c.Value
			}
		}
		return ""
	}
	sess := getCookie("/login?id=1")
	lowpriv := getCookie("/lowpriv")
	if sess == "" {
		t.Fatal("未能取得会话 Cookie")
	}

	industries := []string{"mall", "hospital", "school", "bank", "oa", "gov", "logistics", "hotel", "social", "cms"}
	infoPath := map[string]string{
		"mall": "/api/user/info", "hospital": "/api/patient/info", "school": "/api/student/info",
		"bank": "/api/account/info", "oa": "/api/employee/info", "gov": "/api/citizen/info",
		"logistics": "/api/shipment/info", "hotel": "/api/booking/info", "social": "/api/profile/info", "cms": "/api/article/info",
	}
	listPath := map[string]string{
		"mall": "/api/order/list", "hospital": "/api/record/list", "school": "/api/grade/list",
		"bank": "/api/transaction/list", "oa": "/api/approval/list", "gov": "/api/application/list",
		"logistics": "/api/track/list", "hotel": "/api/order/list", "social": "/api/post/list", "cms": "/api/category/list",
	}
	adminPath := map[string]string{
		"mall": "/api/admin/dashboard", "hospital": "/api/admin/stats", "school": "/api/admin/manage",
		"bank": "/api/admin/overview", "oa": "/api/admin/console", "gov": "/api/admin/portal",
		"logistics": "/api/admin/dispatch", "hotel": "/api/admin/rooms", "social": "/api/admin/moderate", "cms": "/api/admin/settings",
	}

	var endpoints []LogicEndpoint
	for _, ind := range industries {
		// 未授权访问：info 接口无凭据
		endpoints = append(endpoints, LogicEndpoint{URL: base + "/" + ind + infoPath[ind] + "?id=1", Method: "GET", Source: "lab"})
		// 水平越权：list 接口带会话 + id 参数
		endpoints = append(endpoints, LogicEndpoint{URL: base + "/" + ind + listPath[ind] + "?id=1", Method: "GET", Cookie: sess, Params: []string{"id"}, Source: "lab"})
		// 垂直越权：admin 接口带低权会话（OA admin 留给认证绕过专项，避免同 URL 去重冲突）
		if ind != "oa" {
			endpoints = append(endpoints, LogicEndpoint{URL: base + "/" + ind + adminPath[ind], Method: "GET", Cookie: lowpriv, Source: "lab"})
		}
	}
	// 认证绕过：OA admin（原路径 401，变形路径返回数据）
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/oa/api/admin/console", Method: "GET", Source: "lab"})
	// 未授权上传：mall / cms upload
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/mall/api/upload", Method: "POST", Source: "lab"})
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/cms/api/upload", Method: "POST", Source: "lab"})
	// 未授权令牌/任意用户登录：/login 无凭据即发会话
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/login", Method: "GET", Source: "lab"})

	// 综合场景（参考云端真实发现）
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/api/admin/users", Method: "GET", Source: "lab"})  // 凭据明文泄露→登录链
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/debug/trace", Method: "GET", Source: "lab"})      // 调试信息泄露
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/phpinfo.php", Method: "GET", Source: "lab"})      // phpinfo
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/static/config.js", Method: "GET", Source: "lab"}) // 硬编码密钥
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/captcha.php", Method: "GET", Source: "lab"})      // 验证码缺陷
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/api/auth/login", Method: "POST", Source: "lab"})  // 账号枚举
	// 访问控制/认证 weakness 扩展场景
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/admin/login", Method: "POST", Source: "lab"})                          // 默认口令接管
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/api/cors/data", Method: "GET", Source: "lab"})                         // CORS 错误配置
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/internal/roster", Method: "GET", Source: "lab"})                       // XFF 绕过
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/api/file/download?filename=report.txt", Method: "GET", Source: "lab"}) // 路径穿越
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/api/login/captcha", Method: "POST", Source: "lab"})                    // 验证码绕过
	endpoints = append(endpoints, LogicEndpoint{URL: base + "/api/notify?sign=realsign123", Method: "GET", Source: "lab"})           // 签名绕过
	// 敏感文件 / API 文档由 LogicProbe 按 origin 自动扫描（.git/.env/backup.sql/v2/api-docs）

	findings := LogicProbe(context.Background(), endpoints, LogicOptions{
		Timeout: 10 * time.Second, MaxEndpoints: 200, Concurrency: 6,
		LowPrivCookie: lowpriv, AllowUpload: true,
		Logf: func(f string, a ...any) { t.Logf(f, a...) },
	})

	kinds := map[string]int{}
	for _, f := range findings {
		kinds[f.Kind]++
	}
	t.Logf("检出逻辑漏洞统计：%v（共 %d 条）", kinds, len(findings))

	for _, want := range []string{
		LogicUnauthorized, LogicIDOR, LogicVertical, LogicAuthBypass, LogicUpload, LogicBrokenAuth,
		LogicCredLeak, LogicCredLogin, LogicInfoLeak, LogicSensitiveFile, LogicHardcodedSecret,
		LogicAPIDocs, LogicUserEnum, LogicCaptchaWeak,
		LogicDefaultCred, LogicCORS, LogicXFFBypass, LogicFileRead, LogicCaptchaBypass, LogicSignBypass,
	} {
		if kinds[want] == 0 {
			t.Errorf("未能检出 %s 类逻辑漏洞", want)
		}
	}
	// 未授权访问应覆盖多个行业
	if kinds[LogicUnauthorized] < 5 {
		t.Errorf("未授权访问检出行业过少：%d", kinds[LogicUnauthorized])
	}
}
