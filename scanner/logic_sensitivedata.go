package scanner

import (
	"regexp"
	"strings"
)

// 2026-12-31 口径：运行日志泄露 / Git 仓库暴露 / SOAP WSDL 暴露这三类，
// 只有响应里**真的泄露了可利用的敏感信息**才算漏洞：
//   - 账号口令 / 令牌 / 密钥等凭据；
//   - 公民信息三要素（姓名 + 身份证号 / 手机号 / 银行卡号）。
//
// 只泄露内网 IP（如 10.1.1.1）、服务器绝对路径、SQL 语句、表名、接口契约，
// 一律不算漏洞，不再写入 findings。
//
// SensitiveLeakEvidence 返回命中的敏感类别描述；没有命中返回 ("", false)。

var (
	// 口令赋值（形式：password=xxx / "password":"xxx" / pwd: xxx）。
	reLeakPassword = regexp.MustCompile(`(?i)\b(passcode|password|passwd|pwd|pass)\b\s*["']?\s*[=:]\s*["']?([^\s"'&,;<>{}()\[\]]{3,64})`)
	// URL 内嵌凭据：https://user:pass@host/...
	reLeakURLCred = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@`)
	// 令牌/密钥赋值（长度 ≥ 12 的随机串）。
	reLeakTokenVal = regexp.MustCompile(`(?i)\b(token|secret|apikey|api_key|accesskey|access_key|auth_code|private_key)\b\s*["']?\s*[=:]\s*["']?([A-Za-z0-9_\-\.]{12,})`)
	// 身份证号（18 位，含出生日期与校验位格式）。
	reLeakIDCard = regexp.MustCompile(`\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)
	// 带字段标签的手机号。
	reLeakPhone = regexp.MustCompile(`(?i)(?:手机号码|手机号|联系电话|联系方式|电话|phone|mobile|tel|telephone)["']?\s*[：:=]\s*["']?(1[3-9]\d{9})`)
	// JSON 字段形式的手机号。
	reLeakPhoneJSON = regexp.MustCompile(`(?i)"(?:phone|mobile|tel|cellphone|telephone)"\s*:\s*"(1[3-9]\d{9})"`)
	// 带字段标签的真实姓名。
	reLeakRealName = regexp.MustCompile(`(?i)(?:真实姓名|姓名|realname|real_name|fullname|full_name|username|user_name)["']?\s*[：:=]\s*["']?([\p{Han}]{2,4})`)
	// 带字段标签的银行卡号。
	reLeakBankCard = regexp.MustCompile(`(?i)(?:银行卡号|银行卡|bankcard|bank_card|card_no|cardno)["']?\s*[：:=]\s*["']?(\d{16,19})\b`)
)

// leakPlaceholder 判断口令赋值是不是占位/掩码/配置项名，不能当真实凭据。
func leakPlaceholder(v string) bool {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return true
	}
	switch v {
	case "null", "none", "undefined", "true", "false", "password", "passwd", "pwd", "pass",
		"secret", "******", "*****", "****", "***", "xx", "xxx", "xxxx", "xxxxx", "xxxxxx",
		"your_password", "yourpassword", "changeme", "example", "sample", "test", "demo":
		return true
	}
	if strings.HasPrefix(v, "*") || strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "${") ||
		strings.HasPrefix(v, "<") || strings.HasPrefix(v, "your_") || strings.HasPrefix(v, "xxx") {
		return true
	}
	if strings.HasSuffix(v, "...") || strings.HasSuffix(v, "***") {
		return true
	}
	// 含非 ASCII（多为中文说明/表头）不当作真实口令值
	for _, r := range v {
		if r > 127 {
			return true
		}
	}
	return false
}

// SensitiveLeakEvidence 判断响应正文是否真的泄露了敏感信息（凭据 / 公民信息）。
func SensitiveLeakEvidence(body string) (string, bool) {
	if body == "" {
		return "", false
	}

	// 1) 账号口令 / 令牌 / 密钥等凭据。
	if reLeakURLCred.MatchString(body) {
		return "URL 内嵌账号口令", true
	}
	for _, m := range reLeakPassword.FindAllStringSubmatch(body, -1) {
		if !leakPlaceholder(m[2]) {
			return "账号口令（" + m[1] + "=" + maskSecret(m[2]) + "）", true
		}
	}
	for _, m := range reLeakTokenVal.FindAllStringSubmatch(body, -1) {
		if !leakPlaceholder(m[2]) {
			return "令牌/密钥（" + m[1] + "=" + maskSecret(m[2]) + "）", true
		}
	}
	if desc, ok := DetectHardcodedSecret(body); ok {
		return desc, true
	}

	// 2) 公民信息三要素（姓名 + 身份证号 / 手机号 / 银行卡号）。
	idCard := reLeakIDCard.MatchString(body)
	phone := reLeakPhone.MatchString(body) || reLeakPhoneJSON.MatchString(body)
	name := false
	if m := reLeakRealName.FindStringSubmatch(body); m != nil {
		// 「用户名」类占位不当作真实姓名
		n := strings.TrimSpace(m[1])
		if n != "" && n != "用户名" && n != "姓名" && n != "管理员" {
			name = true
		}
	}
	bankCard := reLeakBankCard.MatchString(body)

	switch {
	case idCard:
		return "公民信息（身份证号）", true
	case phone && name:
		return "公民信息（手机号+姓名）", true
	case phone && bankCard:
		return "公民信息（手机号+银行卡号）", true
	case name && bankCard:
		return "公民信息（姓名+银行卡号）", true
	}
	return "", false
}
