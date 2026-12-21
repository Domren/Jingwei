package server

import (
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// CVE PoC 采集的「来源识别」与「脚本类 PoC 转换」。
//
// 采集器原来只认 .yaml/.yml/.md，并且把仓库里任意 YAML 都当成 nuclei 模板丢给解析器——
// 云端实测 83 个仓库、120 个候选模板，解析失败 120、导入 0：绝大多数 YAML 其实是
// docker-compose、GitHub workflow、xray 多步规则之类。这里补三件事：
//  1. YAML 先做 nuclei 形状校验，不合格的直接跳过（不再污染「解析失败」计数）；
//  2. 支持 .py/.sh/.txt 等脚本里的 curl、原始 HTTP 请求、python requests；
//  3. 只有状态码判据的模板不再丢弃，改为「入库但默认停用」，人工复核后可启用。

// cvePocCandidate 一个待入库的模板候选。
type cvePocCandidate struct {
	Content []byte
	Format  string
	// Weak 表示只有状态码判据（没有可靠关键字），入库后默认停用，避免误报。
	Weak bool
}

// cvePocExtOK 是采集器会读的扩展名：nuclei/xray/afrog YAML、Markdown，以及脚本类 PoC。
func cvePocExtOK(base string) bool {
	for _, ext := range []string{".yaml", ".yml", ".md", ".py", ".sh", ".txt", ".rb", ".js", ".php", ".pl"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// cvePocTitleFromName 用文件名兜底当模板标题（去掉扩展名和 CVE 编号）。
func cvePocTitleFromName(base, cveID string) string {
	title := strings.TrimSuffix(base, path.Ext(base))
	title = strings.ReplaceAll(title, "_", "-")
	if title == "" || strings.EqualFold(title, strings.ToLower(cveID)) {
		return cveID
	}
	return title
}

// cvePocName 把采集到的 PoC 标题规范成 POC 库里可读的名称。
// Markdown 仓库里大量标题是 "poc"/"exploit"/"<div align=\"center\">" 这类占位或 HTML
// 片段，直接入库会让 POC 库几乎全是同名脏条目；这类名称统一以 CVE 编号兜底。
func cvePocName(title, cveID string) string {
	id := strings.ToUpper(strings.TrimSpace(cveID))
	t := strings.TrimSpace(title)
	low := strings.ToLower(t)
	placeholder := low == "" || low == "poc" || low == "exploit" || low == "exp" || low == "scan" ||
		low == "test" || low == "main" || low == "ftp" || low == "setup" || low == "provision" ||
		low == "check" || low == "check-version" || low == "test-blind" || low == "safechecker" ||
		low == "scan-poc" || low == "poc.yaml" || strings.HasPrefix(t, "<") ||
		strings.HasPrefix(t, "![") || strings.HasPrefix(t, "<!--") || strings.HasPrefix(t, "#")
	if placeholder {
		if id != "" {
			return id
		}
		return t
	}
	// 标题里已经带 CVE 编号的保留原标题（信息量更大），否则拼上编号便于识别。
	if id != "" && !strings.Contains(strings.ToUpper(t), id) {
		return id + " · " + t
	}
	return t
}

// cvePocCleanTags 对标签做小写去重，并剔除与 CVE 编号重复的标签
// （采集模板的 tags 里普遍写了 cve-2026-xxxx，与 cve_id 列重复展示）。
func cvePocCleanTags(tags []string, cveID string) []string {
	id := strings.ToLower(strings.TrimSpace(cveID))
	seen := make(map[string]struct{}, len(tags))
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		t := strings.TrimSpace(tag)
		if t == "" {
			continue
		}
		key := strings.ToLower(t)
		if id != "" && (key == id || key == strings.ReplaceAll(id, "-", "")) {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	return out
}

// cvePocProtocolKeys 是 nuclei 模板的协议根键，与 pocparse.detectProtocol 保持一致。
var cvePocProtocolKeys = []string{
	"http", "requests", "tcp", "udp", "network", "dns", "file",
	"headless", "ssl", "websocket", "whois", "code", "javascript", "workflows",
}

// cvePocLooksLikeNuclei 判断一份 YAML 是不是 nuclei 模板：
// 必须有 info.name，且至少有一个协议根键。
// 这一关挡掉 docker-compose / workflow / 各类配置，同时把 xray、afrog 留给专用转换器。
func cvePocLooksLikeNuclei(content []byte) bool {
	var root map[string]any
	if err := yaml.Unmarshal(content, &root); err != nil {
		return false
	}
	info, ok := root["info"].(map[string]any)
	if !ok {
		return false
	}
	name, _ := info["name"].(string)
	if strings.TrimSpace(name) == "" {
		return false
	}
	for _, k := range cvePocProtocolKeys {
		if _, ok := root[k]; ok {
			return true
		}
	}
	return false
}

// cvePocRelevantPath 判断仓库条目路径是否与目标 CVE 相关。
// 仓库名里没有 CVE 编号时必须过这一关，否则大杂烩仓库里几百个无关模板会被挂到当前 CVE 名下。
func cvePocRelevantPath(entryPath, cveID string) bool {
	p := strings.ToLower(entryPath)
	p = strings.NewReplacer("_", "-", " ", "-").Replace(p)
	id := strings.ToLower(strings.TrimSpace(cveID))
	if id == "" {
		return true
	}
	if strings.Contains(p, id) {
		return true
	}
	// 去掉 "cve-" 前缀再比一次，容忍 CVE_2026_1234 / 2026-1234 这类写法。
	if i := strings.Index(id, "-"); i >= 0 && len(id) > i+1 {
		if strings.Contains(p, id[i+1:]) {
			return true
		}
	}
	return false
}

// cvePocContentMentions 判断文件内容里是否提到目标 CVE。
// 很多专库仓库名和文件名都不带 CVE 编号（例如 asaftd-vpn-detection），
// 只看路径会把它们整仓跳过；内容里写了 CVE 就说明确实是这个漏洞的 PoC。
func cvePocContentMentions(content []byte, cveID string) bool {
	id := strings.ToLower(strings.TrimSpace(cveID))
	if id == "" {
		return true
	}
	text := strings.ToLower(string(content))
	if len(text) > 200000 {
		text = text[:200000]
	}
	// 容忍 CVE_2026_12345 / CVE 2026 12345 这类写法
	text = strings.NewReplacer("_", "-", " ", "-").Replace(text)
	if strings.Contains(text, id) {
		return true
	}
	if i := strings.Index(id, "-"); i >= 0 && len(id) > i+1 {
		return strings.Contains(text, id[i+1:])
	}
	return false
}

// cvePocSkipEntry 跳过明显与 PoC 无关的路径和文件名。
func cvePocSkipEntry(entryPath, base string) bool {
	p := "/" + strings.ToLower(strings.TrimPrefix(entryPath, "/"))
	for _, seg := range []string{"/.github/", "/.git/", "/node_modules/", "/vendor/", "/__pycache__/", "/.idea/", "/dist/", "/build/"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	switch base {
	case "requirements.txt", "setup.py", "package.json", "package-lock.json", "go.mod", "go.sum",
		"license", "license.md", "makefile", "dockerfile", ".gitignore", "changelog.md":
		return true
	}
	return false
}

var (
	reCvePocCurl     = regexp.MustCompile(`(?is)\bcurl\b((?:[^\n\\]|\\\n|\\\r\n)*)`)
	reCvePocPyReq    = regexp.MustCompile(`(?is)\brequests\s*\.\s*(get|post|put|delete|head|patch|request)\s*\(([^)]{0,1000})\)`)
	reCvePocPyMethod = regexp.MustCompile(`(?i)method\s*=\s*["']([A-Z]+)["']`)
	reCvePocDictKV   = regexp.MustCompile(`["']([A-Za-z0-9_.-]{1,60})["']\s*:\s*["']([^"']{0,300})["']`)
	reCvePocInText   = regexp.MustCompile(`["']([^"'\n]{4,80})["']\s+in\s+[A-Za-z_][A-Za-z0-9_]*\s*\.\s*(?:text|content|body)`)
	reCvePocInVar    = regexp.MustCompile(`["']([^"'\n]{4,80})["']\s+in\s+([A-Za-z_][A-Za-z0-9_.]*)`)
	reCvePocJSONKey  = regexp.MustCompile(`\.\s*get\(\s*["']([A-Za-z_][A-Za-z0-9_]{3,40})["']\s*\)`)
	reCvePocMarker   = regexp.MustCompile("(?i)(?:success\\s+marker|marker|标记)\\s*[:：]\\s*`?([A-Za-z0-9_-]{6,40})`?")
	reCvePocAssertIn = regexp.MustCompile(`(?i)assert\s+["']([^"'\n]{4,80})["']\s+in\b`)
	reCvePocGrep     = regexp.MustCompile(`grep\s+(?:-[A-Za-z]+\s+)*["']([^"'\n]{4,80})["']`)
	reCvePocAssign   = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*f?["']([^"'\n]{1,300})["']`)
	reCvePocPathLit  = regexp.MustCompile(`["'](/[^"'\s]{1,200})["']`)
	// http.client: conn.request("POST", "/path", body=b"...")
	reCvePocHTTPCli = regexp.MustCompile(`(?is)\.\s*request\s*\(\s*["']([A-Za-z]+)["']\s*,\s*["']([^"']{0,300})["']([^)]{0,800})\)`)
	// urllib.request.Request(url, data=..., method="POST")
	reCvePocUrllib   = regexp.MustCompile(`(?is)urllib\s*\.\s*request\s*\.\s*Request\s*\(([^)]{0,900})\)`)
	reCvePocBodyLit  = regexp.MustCompile(`(?is)\bbody\s*=\s*b?["']([^"']{0,1000})["']`)
	reCvePocDataLit  = regexp.MustCompile(`(?is)\bdata\s*=\s*b?["']([^"']{0,1000})["']`)
	reCvePocMethodEq = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']([A-Z]+)["']`)
	// requests.Session() 之后的 s.post(...) 写法
	reCvePocSessCall = regexp.MustCompile(`(?is)\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(get|post|put|delete|head|patch)\s*\(([^)]{0,1000})\)`)
)

// cvePocRespishVars 是「装响应内容」的常见变量名，用来判断 `if "xxx" in <var>` 是不是响应判据。
var cvePocRespishVars = map[string]bool{
	"raw": true, "resp": true, "response": true, "r": true, "res": true, "text": true,
	"body": true, "content": true, "data": true, "out": true, "output": true, "line": true,
	"result": true, "html": true, "page": true, "buf": true, "s": true,
}

// cvePocFromScript 从脚本类 PoC（.py/.sh/.txt 等）里提取请求，转成 nuclei 模板。
// 支持三种写法：curl 命令、原始 HTTP 请求、python requests 调用。
func cvePocFromScript(content []byte, cveID, fallbackTitle string) []cvePocCandidate {
	text := string(content)
	if len(text) > 200000 {
		text = text[:200000]
	}
	var out []cvePocCandidate
	words := cvePocScriptWords(text)
	vars := cvePocPyVars(text)

	// 1) curl 命令（README / .sh 里最常见）
	for _, m := range reCvePocCurl.FindAllStringSubmatch(text, -1) {
		if req, ok := cvePocParseCurl(m[1]); ok {
			if c, ok := cvePocBuildReqTemplate(req, cveID, fallbackTitle, "curl", words); ok {
				out = append(out, c)
			}
		}
		if len(out) >= 3 {
			return out
		}
	}

	// 2) 原始 HTTP 请求（.txt / .py 里的报文）
	for _, c := range cvePocRawRequests(text, cveID, fallbackTitle, words) {
		out = append(out, c)
		if len(out) >= 3 {
			return out
		}
	}

	// 3) python requests（含 requests.Session() 之后的 s.post(...) 写法）
	for _, m := range reCvePocPyReq.FindAllStringSubmatch(text, -1) {
		if req, ok := cvePocParsePyRequests(m[1], m[2], vars); ok {
			if c, ok := cvePocBuildReqTemplate(req, cveID, fallbackTitle, "python", words); ok {
				out = append(out, c)
			}
		}
		if len(out) >= 3 {
			return out
		}
	}
	if strings.Contains(text, "requests.Session(") {
		for _, m := range reCvePocSessCall.FindAllStringSubmatch(text, -1) {
			if req, ok := cvePocParsePyRequests(m[2], m[3], vars); ok {
				if c, ok := cvePocBuildReqTemplate(req, cveID, fallbackTitle, "python-session", words); ok {
					out = append(out, c)
				}
			}
			if len(out) >= 3 {
				return out
			}
		}
	}

	// 4) http.client：conn.request("POST", "/path", body=b"...")
	for _, m := range reCvePocHTTPCli.FindAllStringSubmatch(text, -1) {
		req := cvePocReq{Method: strings.ToUpper(m[1]), Path: m[2], Headers: map[string]string{}}
		if bm := reCvePocBodyLit.FindStringSubmatch(m[3]); len(bm) == 2 {
			req.Body = bm[1]
		}
		if c, ok := cvePocBuildReqTemplate(req, cveID, fallbackTitle, "http.client", words); ok {
			out = append(out, c)
		}
		if len(out) >= 3 {
			return out
		}
	}

	// 5) urllib.request.Request(url, data=..., method="POST")
	for _, m := range reCvePocUrllib.FindAllStringSubmatch(text, -1) {
		args := m[1]
		first := strings.TrimSpace(strings.SplitN(args, ",", 2)[0])
		first = strings.Trim(first, `"'`)
		if vars != nil {
			if v, ok := vars[first]; ok {
				first = v
			}
		}
		req := cvePocReq{Headers: map[string]string{}, Path: cvePocURLToPath(first)}
		if req.Path == "" {
			continue
		}
		switch {
		case reCvePocMethodEq.MatchString(args):
			mm := reCvePocMethodEq.FindStringSubmatch(args)
			req.Method = strings.ToUpper(mm[1])
		case reCvePocDataLit.MatchString(args):
			req.Method = "POST"
		default:
			req.Method = "GET"
		}
		if dm := reCvePocDataLit.FindStringSubmatch(args); len(dm) == 2 {
			req.Body = dm[1]
		}
		if c, ok := cvePocBuildReqTemplate(req, cveID, fallbackTitle, "urllib", words); ok {
			out = append(out, c)
		}
		if len(out) >= 3 {
			return out
		}
	}
	return out
}

// cvePocPyVars 收集脚本里的简单字符串赋值，用来把 requests.get(url) 里的变量还原成 URL。
func cvePocPyVars(text string) map[string]string {
	vars := map[string]string{}
	for _, m := range reCvePocAssign.FindAllStringSubmatch(text, -1) {
		vars[m[1]] = m[2]
	}
	return vars
}

// cvePocScriptWords 从脚本里找「响应里应该出现」的判据关键字。
func cvePocScriptWords(text string) []string {
	var words []string
	seen := map[string]bool{}
	add := func(w string) {
		w = strings.TrimSpace(w)
		if len(w) < 4 || len(w) > 80 || seen[w] || cvePocGenericWords[strings.ToLower(w)] {
			return
		}
		seen[w] = true
		words = append(words, w)
	}
	for _, m := range reCvePocInText.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	// `if "xxx" in raw` 这类：变量名像响应内容才认，避免把普通字符串比较当判据
	for _, m := range reCvePocInVar.FindAllStringSubmatch(text, -1) {
		name := strings.ToLower(strings.TrimSpace(m[2]))
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		if cvePocRespishVars[name] {
			add(m[1])
		}
	}
	// r.get("KEY")：解析 JSON 响应后取的字段名
	for _, m := range reCvePocJSONKey.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	// README 里的「Success marker: XXX」
	for _, m := range reCvePocMarker.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reCvePocAssertIn.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range reCvePocGrep.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	if len(words) > 3 {
		words = words[:3]
	}
	return words
}

// cvePocReq 是一次待转换的请求。
type cvePocReq struct {
	Method  string
	Path    string
	Headers map[string]string
	Body    string
	Raw     []string // 非空时直接用 raw 请求
}

// cvePocParseCurl 解析 curl 参数串。
func cvePocParseCurl(args string) (cvePocReq, bool) {
	tokens := cvePocShellTokens(strings.ReplaceAll(args, "\\\n", " "))
	req := cvePocReq{Method: "", Headers: map[string]string{}}
	var data []string
	url := ""
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		next := func() string {
			if i+1 < len(tokens) {
				i++
				return tokens[i]
			}
			return ""
		}
		switch {
		case t == "-X" || t == "--request":
			req.Method = strings.ToUpper(next())
		case t == "-H" || t == "--header":
			h := next()
			if k, v, ok := strings.Cut(h, ":"); ok {
				req.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		case t == "-b" || t == "--cookie":
			req.Headers["Cookie"] = next()
		case t == "-d" || t == "--data" || t == "--data-raw" || t == "--data-binary" || t == "--data-urlencode":
			if v := next(); v != "" {
				data = append(data, v)
			}
		case t == "-A" || t == "--user-agent":
			req.Headers["User-Agent"] = next()
		case strings.HasPrefix(t, "-"):
			// 其余开关（-k/-s/-i/-L/--path-as-is…）忽略；带值的未知开关跳过它的值
			if !strings.Contains(t, "=") && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") &&
				!strings.HasPrefix(tokens[i+1], "http") {
				i++
			}
		case url == "" && (strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") || strings.HasPrefix(t, "/")):
			url = t
		}
	}
	if url == "" {
		return req, false
	}
	req.Path = cvePocURLToPath(url)
	if req.Path == "" {
		return req, false
	}
	if len(data) > 0 {
		req.Body = strings.Join(data, "&")
		if req.Method == "" {
			req.Method = "POST"
		}
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	return req, true
}

// cvePocParsePyRequests 解析 requests.get/post(...) 调用。
func cvePocParsePyRequests(fn, args string, vars map[string]string) (cvePocReq, bool) {
	req := cvePocReq{Method: strings.ToUpper(fn), Headers: map[string]string{}}
	if strings.EqualFold(fn, "request") {
		if m := reCvePocPyMethod.FindStringSubmatch(args); len(m) == 2 {
			req.Method = strings.ToUpper(m[1])
		} else {
			req.Method = "GET"
		}
	}
	// 第一个参数是 URL：可能是字面量、f-string，也可能是变量（回查脚本里的赋值）
	first := strings.TrimSpace(strings.SplitN(args, ",", 2)[0])
	first = strings.Trim(first, `"'`)
	if vars != nil {
		if v, ok := vars[first]; ok {
			first = v
		}
	}
	path := ""
	if strings.Contains(first, "://") || strings.HasPrefix(first, "/") {
		path = cvePocURLToPath(first)
	}
	if path == "" {
		if i := strings.Index(args, "http"); i >= 0 {
			rest := args[i:]
			if j := strings.IndexAny(rest, "\"'"); j >= 0 {
				rest = rest[:j]
			}
			path = cvePocURLToPath(rest)
		}
	}
	if path == "" {
		if m := reCvePocPathLit.FindStringSubmatch(args); len(m) == 2 {
			path = m[1]
		}
	}
	if path == "" {
		return req, false
	}
	req.Path = path
	// headers / data / json 里的简单字面量键值
	for _, m := range reCvePocDictKV.FindAllStringSubmatch(args, -1) {
		k, v := m[1], m[2]
		lower := strings.ToLower(k)
		switch {
		case lower == "headers" || lower == "data" || lower == "json" || lower == "params" || lower == "cookies":
			continue
		case strings.Contains(strings.ToLower(args), "headers") && cvePocHeaderLike(k):
			req.Headers[k] = v
		}
	}
	if strings.Contains(args, "json=") || strings.Contains(args, "data=") {
		if body := cvePocPyBody(args); body != "" {
			req.Body = body
			if _, ok := req.Headers["Content-Type"]; !ok && strings.Contains(args, "json=") {
				req.Headers["Content-Type"] = "application/json"
			}
		}
	}
	return req, true
}

func cvePocHeaderLike(k string) bool {
	lower := strings.ToLower(k)
	for _, h := range []string{"content-type", "user-agent", "cookie", "authorization", "accept", "referer", "x-", "token"} {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return strings.Contains(k, "-")
}

// cvePocPyBody 从 data=/json= 后面抠出简单字面量字典，拼成请求体。
func cvePocPyBody(args string) string {
	idx := strings.Index(args, "json=")
	if idx < 0 {
		idx = strings.Index(args, "data=")
	}
	if idx < 0 {
		return ""
	}
	rest := args[idx:]
	open := strings.Index(rest, "{")
	if open < 0 {
		// data="a=1&b=2" 这种直接是字符串
		if m := regexp.MustCompile(`(?:data|json)\s*=\s*["']([^"']{1,1000})["']`).FindStringSubmatch(rest); len(m) == 2 {
			return m[1]
		}
		return ""
	}
	depth, end := 0, -1
	for i := open; i < len(rest); i++ {
		switch rest[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i + 1
			}
		}
		if end > 0 {
			break
		}
	}
	if end < 0 {
		return ""
	}
	blob := rest[open:end]
	kvs := reCvePocDictKV.FindAllStringSubmatch(blob, -1)
	if len(kvs) == 0 {
		return ""
	}
	if strings.Contains(args, "json=") {
		parts := make([]string, 0, len(kvs))
		for _, kv := range kvs {
			parts = append(parts, `"`+kv[1]+`":"`+kv[2]+`"`)
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	parts := make([]string, 0, len(kvs))
	for _, kv := range kvs {
		parts = append(parts, kv[1]+"="+kv[2])
	}
	return strings.Join(parts, "&")
}

// cvePocShellTokens 极简 shell 分词：支持单双引号与转义。
func cvePocShellTokens(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, has := false, false, false
	flush := func() {
		if has {
			out = append(out, cur.String())
			cur.Reset()
			has = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && !inSingle:
			i++
			cur.WriteByte(s[i])
			has = true
		case c == '\'' && !inDouble:
			inSingle = !inSingle
			has = true
		case c == '"' && !inSingle:
			inDouble = !inDouble
			has = true
		case (c == ' ' || c == '\t' || c == '\n' || c == '\r') && !inSingle && !inDouble:
			flush()
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	flush()
	return out
}

// cvePocURLToPath 把 URL 变成 nuclei 路径：保留 path+query，host 换成 {{BaseURL}}。
func cvePocURLToPath(raw string) string {
	raw = strings.TrimSpace(strings.Trim(raw, `"'`))
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") {
		return raw
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return "/"
	}
	path := rest[slash:]
	// 去掉可能夹在路径里的模板变量花括号片段里的空格
	return path
}

// cvePocRawRequests 从文本里找「METHOD path HTTP/1.x」开头的原始请求块。
func cvePocRawRequests(text, cveID, title string, words []string) []cvePocCandidate {
	var out []cvePocCandidate
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		m := reCvePocHTTPReq.FindStringSubmatch(strings.TrimSpace(lines[i]))
		if len(m) != 3 {
			continue
		}
		method, path := strings.ToUpper(m[1]), m[2]
		raw := []string{method + " " + path + " HTTP/1.1", "Host: {{Hostname}}"}
		body := []string{}
		inBody := false
		for _, ln := range lines[i+1:] {
			trimmed := strings.TrimSpace(ln)
			if !inBody {
				if trimmed == "" {
					inBody = true
					continue
				}
				if reCvePocHTTPReq.MatchString(trimmed) || strings.HasPrefix(trimmed, "```") {
					break
				}
				if k, v, ok := strings.Cut(ln, ":"); ok {
					key := strings.ToLower(strings.TrimSpace(k))
					if cvePocDropHeaders[key] {
						continue
					}
					raw = append(raw, strings.TrimSpace(k)+": "+strings.TrimSpace(v))
				}
			} else {
				if strings.HasPrefix(trimmed, "```") {
					break
				}
				body = append(body, ln)
			}
		}
		if len(body) > 0 {
			raw = append(raw, "")
			raw = append(raw, body...)
		}
		req := cvePocReq{Method: method, Path: path, Raw: raw}
		if c, ok := cvePocBuildReqTemplate(req, cveID, title, "raw-http", words); ok {
			out = append(out, c)
		}
		if len(out) >= 2 {
			break
		}
	}
	return out
}

// cvePocBuildReqTemplate 把解析出的请求拼成 nuclei 模板。
func cvePocBuildReqTemplate(req cvePocReq, cveID, title, format string, words []string) (cvePocCandidate, bool) {
	if strings.TrimSpace(req.Path) == "" && len(req.Raw) == 0 {
		return cvePocCandidate{}, false
	}
	matchers := []nucMatcher{{Type: "status", Status: []int{200}}}
	for _, w := range words {
		matchers = append(matchers, nucMatcher{Type: "word", Words: []string{w}})
	}
	nreq := nucReq{MatchersCondition: "and", Matchers: matchers}
	if len(req.Raw) > 0 {
		nreq.Raw = req.Raw
	} else {
		path := req.Path
		if !strings.HasPrefix(path, "{{") && !strings.HasPrefix(path, "http") {
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			path = "{{BaseURL}}" + path
		}
		nreq.Method = []string{strings.ToUpper(orDefault(req.Method, "GET"))}
		nreq.Path = []string{path}
		if len(req.Headers) > 0 {
			nreq.Headers = req.Headers
		}
		nreq.Body = req.Body
	}
	if title == "" {
		title = cveID
	}
	tpl := nucTpl{
		ID: cvePocID(cveID, format+":"+title+req.Method+req.Path+req.Body+strings.Join(req.Raw, "\n")),
		Info: nucInfo{
			Name: title, Author: "cve-poc-import", Severity: "high",
			Description:    "由 " + format + " 形式的 PoC 自动转换（CVE PoC 采集）",
			Tags:           []string{"cve-poc", strings.ToLower(cveID)},
			Classification: cvePocClass(cveID),
		},
		HTTP: []nucReq{nreq},
	}
	b, err := cvePocMarshal(tpl)
	if err != nil {
		return cvePocCandidate{}, false
	}
	return cvePocCandidate{Content: b, Format: format, Weak: len(words) == 0}, true
}
