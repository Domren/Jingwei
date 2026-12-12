package server

import (
	"net/url"
	"path"
	"strings"

	"github.com/Domren/jingwei/db"
)

// 壳模板支持的语言。classic ASP（VBScript）单独一种：它没有 .NET 的加密库，
// 走的是另一套协议实现，见 scanner 侧的 ASP 模板。
const (
	shellTypePHP  = "php"
	shellTypeJSP  = "jsp"
	shellTypeASPX = "aspx"
	shellTypeASP  = "asp"
)

// normalizeShellType 识别调用方显式指定的语言。
//
// 返回空串表示「没指定或认不出来」，交给后续的自动选型；不要在这里悄悄回落到
// php——那会让「指定了但不支持」和「没指定」这两种情况混在一起，排障时分不清
// 是选型没生效还是模板不支持。
func normalizeShellType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "php":
		return shellTypePHP
	case "jsp", "jspx":
		return shellTypeJSP
	case "aspx", "ashx", "asmx":
		return shellTypeASPX
	case "asp":
		return shellTypeASP
	}
	return ""
}

// shellTypeFromURL 从 URL 路径的扩展名判断语言。
//
// 落地路径比上传入口更可信：落地路径决定这个文件会被什么解释器执行，
// 而上传入口可能是统一网关（.php 入口后面挂的是 JSP 应用）。
func shellTypeFromURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(u.Path), "."))
	switch ext {
	case "php", "phtml", "php5", "phar":
		return shellTypePHP
	case "jsp", "jspx", "jspf":
		return shellTypeJSP
	case "aspx", "ashx", "asmx":
		return shellTypeASPX
	case "asp":
		return shellTypeASP
	}
	return ""
}

// shellTypeFromProducts 从指纹 product 里判断语言。
//
// 分三轮，从可信到不可信：
//  1. 直接语言标记（php / jsp / aspx）—— 扫描器确认过这就是运行时语言
//  2. 中间件推断（tomcat / weblogic / iis / ...）—— 只能说明「大概率是」，
//     因为同一个站点可能同时挂着 PHP 前端和 Java 后端
//  3. 裸 asp —— 经典 ASP
//
// 裸 asp 必须放在**整轮之后**而不是和 aspx 同一轮：`["asp", "asp.net"]` 里
// 第一轮扫到 "asp" 就会提前命中精确匹配，而真正的 asp.net 在后面还没扫到。
//
// 为什么不按 products 顺序取第一个匹配：DB 返回顺序不稳定，同一组指纹
// 两次选型可能选出不同语言，注入行为就不可复现了。
func shellTypeFromProducts(products []string) string {
	for _, p := range products {
		p = strings.ToLower(p)
		switch {
		case strings.Contains(p, "asp.net") || strings.Contains(p, "aspnet") ||
			strings.Contains(p, "aspx") || strings.Contains(p, "ashx"):
			return shellTypeASPX
		case strings.Contains(p, "jsp") || strings.Contains(p, "jspx"):
			return shellTypeJSP
		case strings.Contains(p, "php"):
			return shellTypePHP
		}
	}
	for _, p := range products {
		p = strings.ToLower(p)
		if strings.Contains(p, "iis") || strings.Contains(p, "dotnet") {
			return shellTypeASPX
		}
		if strings.Contains(p, "tomcat") || strings.Contains(p, "java") ||
			strings.Contains(p, "weblogic") || strings.Contains(p, "resin") ||
			strings.Contains(p, "jetty") || strings.Contains(p, "jboss") {
			return shellTypeJSP
		}
	}
	for _, p := range products {
		if strings.ToLower(strings.TrimSpace(p)) == "asp" {
			return shellTypeASP
		}
	}
	for _, p := range products {
		if strings.Contains(strings.ToLower(p), "asp") {
			return shellTypeASP
		}
	}
	return ""
}

// shellTemplateSupported 判断该语言是否有可用的 v2 壳模板。
//
// 经典 ASP（VBScript）目前**没有**模板：它没有 AES/HMAC 库，纯 VBScript 实现
// 加密要另起一套协议，而本机没有 IIS 无法实测。识别得到但没有模板，所以
// 自动选型必须跳过它——否则注入会在生成载荷时报「不支持的加密 shell 类型」。
//
// 显式指定 asp 时不做这个过滤：那是调用方明确要求，让它带着清晰的错误失败，
// 比悄悄换成 php 更诚实。
func shellTemplateSupported(shellType string) bool {
	switch shellType {
	case shellTypePHP, shellTypeJSP, shellTypeASPX:
		return true
	}
	return false
}

// resolveShellType 决定注入用哪种语言的壳模板，返回（类型, 理由）。
//
// 优先级从高到低：
//  1. 调用方显式指定 —— 尊重人工判断，不猜
//  2. 落地路径扩展名 —— 决定文件被什么解释器执行，最可信
//  3. 上传入口扩展名 —— 可能是统一网关，可信度次之
//  4. 目标指纹 —— 扫描阶段认出来的技术栈
//  5. 默认 php —— 历史默认行为
//
// 自动推断出来的类型如果没有对应模板（如经典 asp），继续往下一个线索走，
// 理由里会说明跳过了什么——不静默降级。
//
// 这里只决定「用哪个模板」，不碰任何授权判断：任务能跑到这一步说明注入闸门
// 已经放行，选型不构成绕过。
func resolveShellType(pg *db.DB, explicit, landURL, uploadURL, target string) (string, string) {
	if t := normalizeShellType(explicit); t != "" {
		// 显式指定不做模板可用性过滤：调用方要的就是这个，失败要失败得清楚。
		return t, "显式指定 shell_type=" + t
	}
	var skipped []string
	accept := func(t, why string) (string, string, bool) {
		if shellTemplateSupported(t) {
			if len(skipped) > 0 {
				why += "（已跳过无模板的 " + strings.Join(skipped, "/") + "）"
			}
			return t, why, true
		}
		skipped = append(skipped, t)
		return "", "", false
	}

	if t := shellTypeFromURL(landURL); t != "" {
		if got, why, ok := accept(t, "落地路径扩展名推断为 "+t); ok {
			return got, why
		}
	}
	if t := shellTypeFromURL(uploadURL); t != "" {
		if got, why, ok := accept(t, "上传入口扩展名推断为 "+t); ok {
			return got, why
		}
	}
	if pg != nil {
		for _, candidate := range []string{landURL, uploadURL, target} {
			candidate = strings.TrimSpace(candidate)
			if candidate == "" {
				continue
			}
			products, err := pg.FingerprintProductsByURL(candidate)
			if err != nil || len(products) == 0 {
				continue
			}
			if t := shellTypeFromProducts(products); t != "" {
				why := "目标指纹命中 " + strings.Join(products, "/") + "，推断为 " + t
				if got, w, ok := accept(t, why); ok {
					return got, w
				}
			}
		}
	}
	reason := "无法判断目标技术栈，回落默认 php"
	if len(skipped) > 0 {
		reason = "识别到 " + strings.Join(skipped, "/") + " 但暂无可用模板，回落默认 php"
	}
	return shellTypePHP, reason
}
