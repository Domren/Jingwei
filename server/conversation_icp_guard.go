package server

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Domren/jingwei/db"
)

// 对话里的硬约束：企业名必须先过精卫自己的 ICP 查询，再谈渗透。
//
// 为什么放在服务端而不是只写进提示词：模型看到「XX 有限公司」最常见的反应是
// 直接编一个域名，或者跳过侦察去讲漏洞思路。写提示词只能降低概率，这里在
// turn 启动时就把 ICP 查完、把真实域名拼进消息——顺序由代码保证，模型只能基于
// 真实备案结果往下走。

// targetInMessageRe 判断消息里是否已经给了明确目标（域名或 IP）。有目标就不强制走 ICP。
var targetInMessageRe = regexp.MustCompile(`(?i)\b(?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3})\b`)

const maxICPFirstCompanies = 3

// hasExplicitTarget 报告消息里是否已给出域名/IP。
func hasExplicitTarget(msg string) bool {
	return targetInMessageRe.MatchString(msg)
}

// icpFirstForConversation 在对话 turn 开始前执行 ICP 备案查询，并把结果拼进消息。
// 返回 (增强后的消息, 是否实际执行了查询)。查询失败不阻断对话——把失败原因写进
// 消息让模型如实转述，比直接报错更接近「先查了、查不到」的事实。
func (s *Server) icpFirstForConversation(ctx context.Context, c *db.Conversation, msg string, emit func(db.Activity)) (string, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || c == nil {
		return msg, false
	}
	// 已经有明确目标（域名/IP）就不插手：用户是在指着某个站说话。
	if hasExplicitTarget(msg) {
		return msg, false
	}
	companies := extractCompanyNames(msg)
	if len(companies) == 0 {
		return msg, false
	}
	if len(companies) > maxICPFirstCompanies {
		companies = companies[:maxICPFirstCompanies]
	}
	emit(db.Activity{Worker: "prescan", Kind: "text",
		Summary: fmt.Sprintf("硬约束：消息里是企业名称、没有域名 —— 先用 ICP 备案库查询 %s", strings.Join(companies, "、"))})

	taskID := int64(0)
	var lines []string
	var missing []string
	for _, company := range companies {
		if ctx.Err() != nil {
			return msg, false
		}
		res, err := s.icpQuery(ctx, company)
		if err != nil {
			emit(db.Activity{Worker: "prescan", Kind: "text",
				Summary: fmt.Sprintf("ICP 查询失败（%s）：%v", company, err)})
			lines = append(lines, fmt.Sprintf("- %s：ICP 查询失败（%v）", company, err))
			continue
		}
		domains, _ := s.icpPersistAssets(res, taskID)
		if len(domains) == 0 {
			missing = append(missing, company)
			emit(db.Activity{Worker: "prescan", Kind: "text",
				Summary: fmt.Sprintf("ICP 查询完成：%s 没有备案记录", company)})
			lines = append(lines, fmt.Sprintf("- %s：备案库无记录（共 %d 条）", company, res.Total))
			continue
		}
		emit(db.Activity{Worker: "prescan", Kind: "text",
			Summary: fmt.Sprintf("ICP 查询完成：%s → %s（已写入资产库）", company, strings.Join(domains, ", "))})
		lines = append(lines, fmt.Sprintf("- %s → %s（备案 %d 条，已写入资产库）", company, strings.Join(domains, ", "), res.Total))
	}
	if len(lines) == 0 {
		return msg, false
	}

	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n━━ 系统已自动执行的 ICP 备案查询（真实结果，以此为准）━━\n")
	b.WriteString(strings.Join(lines, "\n"))
	if len(missing) > 0 {
		b.WriteString("\n\n无备案记录：" + strings.Join(missing, "、") +
			" —— 这些企业查不到域名。不要猜测、不要用第三方数据补全，直接告诉用户「该企业没有备案记录」。")
	}
	b.WriteString("\n\n以上是真实备案结果。之后按用户意图选一步，不要机械地全走一遍：" +
		"只想看域名就到此为止；想看资产面再用 enumerate_subdomains；想直接验证漏洞用 run_automated_scan。")
	return b.String(), true
}
