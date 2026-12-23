package scanner

import (
	"net/url"
	"regexp"
	"strings"
)

// JS 端点提取（拼接感知）。对标 LinkFinder / BurpJSLinkFinder / xnLinkFinder 的业界做法，
// 并在其基础上补「字符串拼接还原」——这是传统爬虫与目录扫描器做不到、必须读 JS 源码的部分：
//
//  1. 完整引号路径/URL（LinkFinder 同款）："/api/user/info"、"https://host/api/x"
//  2. 相对路径（./ ../ 开头）：LinkFinder 第二组正则
//  3. 拼接头部还原："/api/user/" + id  →  /api/user/{id}
//  4. baseURL 配置还原：axios.create({baseURL:"/api"}) + 相对路径 "/user/list" → /api/user/list
//  5. 模板字面量：`/api/user/${id}` → /api/user/{id}
//
// 只读目标自身内容，拼接结果限定同源，静态资源不计入接口。

var (
	// 引号里的绝对 URL 或站点内路径（含 ./ ../ 相对路径）。
	reJSQuotedPath = regexp.MustCompile("[\"'`](https?://[^\"'`\\s<>]{4,300}|/{1,2}[^\"'`\\s<>]{1,200}|\\.{1,2}/[^\"'`\\s<>]{1,200})[\"'`]")
	// 拼接头部：以 / 结尾的字符串后跟 + （"/api/user/" + id）。
	reJSConcatHead = regexp.MustCompile("[\"'](/[A-Za-z0-9_\\-./]{1,150}/)[\"']\\s*\\+")
	// 完整多段拼接："/api/order/" + oid + "/detail" → 头部 + {id} + 尾部。
	reJSConcatFull = regexp.MustCompile("[\"'](/[A-Za-z0-9_\\-./]{1,150}/)[\"']\\s*\\+\\s*[A-Za-z_$][\\w$]*\\s*\\+\\s*[\"'](/[^\"']{0,150})[\"']")
	// 模板字面量插值：`/api/user/${id}` 或 `/api/user/${id}/detail`。
	reJSTemplateLit = regexp.MustCompile("`(/[^`]{1,200})`")
	// baseURL 配置：baseURL:"..." / baseURL = "..." / base_url / apiBase / API_BASE。
	reJSBaseURL = regexp.MustCompile(`(?i)(?:baseURL|base_url|apiBase|api_base|API_BASE|baseUrl)\s*[:=]\s*["']([^"']{1,200})["']`)
	// 模板插值变量归一。
	reJSInterp = regexp.MustCompile(`\$\{[^}]{1,60}\}|:[a-zA-Z_][a-zA-Z0-9_]{0,40}`)
)

// ExtractJSEndpoints 从 JS 文本提取接口路径（拼接感知），返回同源绝对 URL 清单（去重）。
// origin 形如 https://host[:port]，用于把相对路径/拼接结果补全为绝对 URL。
func ExtractJSEndpoints(jsText, origin string) []string {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return nil
	}
	base := ExtractJSBaseURL(jsText) // baseURL 配置（可能为空）
	seen := map[string]bool{}
	out := []string{}

	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		// 归一插值变量
		path = reJSInterp.ReplaceAllString(path, "{id}")
		// 去掉 query/fragment 便于去重，但保留路径
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		if path == "" || path == "/" {
			return
		}
		// 静态资源跳过
		if isStaticResource(path) {
			return
		}
		var abs string
		if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
			abs = path
		} else if strings.HasPrefix(path, "/") {
			// 绝对路径：若有 baseURL 且路径不是已含 base 前缀，拼上 baseURL
			if base != "" && !strings.HasPrefix(path, base) {
				abs = origin + strings.TrimRight(base, "/") + path
			} else {
				abs = origin + path
			}
		} else {
			// 相对路径（./ ../ 或裸名）：相对 baseURL 或 origin
			if base != "" {
				abs = origin + strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "./")
			} else {
				abs = origin + "/" + strings.TrimLeft(path, "./")
			}
		}
		u, err := url.Parse(abs)
		if err != nil || u.Host == "" {
			return
		}
		// 限定同源
		ou, err := url.Parse(origin)
		if err != nil || u.Host != ou.Host {
			return
		}
		if seen[abs] {
			return
		}
		seen[abs] = true
		out = append(out, abs)
	}

	// 1) 完整引号路径
	for _, m := range reJSQuotedPath.FindAllStringSubmatch(jsText, -1) {
		add(m[1])
	}
	// 2) 完整多段拼接 → 头部 + {id} + 尾部
	for _, m := range reJSConcatFull.FindAllStringSubmatch(jsText, -1) {
		add(m[1] + "{id}" + m[2])
	}
	// 3) 拼接头部 → 补 {id}
	for _, m := range reJSConcatHead.FindAllStringSubmatch(jsText, -1) {
		add(m[1] + "{id}")
	}
	// 4) 模板字面量
	for _, m := range reJSTemplateLit.FindAllStringSubmatch(jsText, -1) {
		if strings.Contains(m[1], "${") || strings.HasPrefix(m[1], "/") {
			add(m[1])
		}
	}
	return out
}

// ExtractJSBaseURL 提取 JS 里的 baseURL 配置（axios/fetch 封装常见），返回路径前缀或空。
func ExtractJSBaseURL(jsText string) string {
	m := reJSBaseURL.FindStringSubmatch(jsText)
	if len(m) < 2 {
		return ""
	}
	base := strings.TrimSpace(m[1])
	// 只取路径部分（去掉可能的绝对域名）
	if strings.HasPrefix(base, "http://") || strings.HasPrefix(base, "https://") {
		if u, err := url.Parse(base); err == nil {
			base = u.Path
		}
	}
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	return strings.TrimRight(base, "/")
}

// isStaticResource 判断路径是否静态资源（不计入接口）。
func isStaticResource(path string) bool {
	lower := strings.ToLower(path)
	for _, ext := range []string{".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
		".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".map", ".pdf", ".zip", ".gz"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
