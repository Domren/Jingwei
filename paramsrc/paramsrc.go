// Package paramsrc 从报文与流量里机械解析「这个参数是从哪来的」（B6）。
//
// 背景：R16 要求每个 POC 参数登记来源，但全靠模型填的结果是——要么空着，要么
// 编一个看起来合理的 URL。参数来源本来就是可以从字节里算出来的东西：URL 的
// query、表单 body、JSON 键、Cookie、请求头，都是报文自带的；值是不是从某个
// 响应或 JS 里读来的，也能用「参数名出现在哪份文档里」反推。
//
// 三层，确定性由强到弱：
//  1. 机械解析（ExtractFromPacket）：报文里直接长着的参数，来源就是这条报文；
//  2. 流量反推（DeriveFromDocs）：名字出现在本任务某份响应/JS 里，来源指向那份文档；
//  3. 模型填写（inferred）：前两层都没有，模型必须写 inferred_reason。
//
// 平台只做前两层；第三层永远由模型负责，且必须说明理由——不代替它编。
package paramsrc

import (
	"encoding/json"
	"net/url"
	"strings"
	"unicode"
)

// Doc 是一份可用于反推来源的文档（响应体或 JS 文件）。
type Doc struct {
	URL         string
	ContentType string
	Body        string
}

// maxSnippet 是片段长度上限。片段是给人看的「它在代码里长这样」，不是全文。
const maxSnippet = 160

// ExtractFromPacket 从一条 HTTP 报文里机械抽出参数。
//
// 输入是完整报文（请求行/头/空行/body）；sourceURL 用来给非路径类来源定位。
// 解析失败一律返回空——机械解析宁可少给，也不能给错。
func ExtractFromPacket(packet, sourceURL string) []ParamSource {
	head, body, ok := splitPacket(packet)
	if !ok {
		return nil
	}
	var out []ParamSource
	method, target := requestLine(head)
	if target == "" {
		// 不是 HTTP 请求报文（可能是命令输出），不做猜测。
		return nil
	}
	// ① URL query：参数就长在请求行里，来源最硬。
	if i := strings.IndexByte(target, '?'); i >= 0 {
		for _, kv := range strings.Split(target[i+1:], "&") {
			k, v, found := strings.Cut(kv, "=")
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			out = append(out, ParamSource{Name: k, Value: unescape(v), Source: "query",
				URL: sourceURL, Detail: "请求行 " + method + " " + pathOnly(target) + " 的查询参数",
				Extracted: true, confidence: 3, seen: found})
		}
	}
	// ② 路径段：/download/:file 这类把值放在路径里的接口。
	if segs := pathSegments(pathOnly(target)); len(segs) > 0 {
		for i, s := range segs {
			if looksLikeValue(s) {
				out = append(out, ParamSource{Name: "path_segment_" + itoa(i+1), Value: s, Source: "path",
					URL: sourceURL, Detail: "URL 路径第 " + itoa(i+1) + " 段", Extracted: true, confidence: 1})
			}
		}
	}
	headers := parseHeaders(head)
	// ③ Cookie：会话参数与业务参数都可能在这里。
	for _, line := range headers["cookie"] {
		for _, kv := range strings.Split(line, ";") {
			k, v, found := strings.Cut(strings.TrimSpace(kv), "=")
			if !found || strings.TrimSpace(k) == "" {
				continue
			}
			out = append(out, ParamSource{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v), Source: "cookie",
				URL: sourceURL, Detail: "请求头 Cookie", Extracted: true, confidence: 2})
		}
	}
	// ④ body：按 Content-Type 分派。
	rawCT := strings.Join(headers["content-type"], ";")
	ct := strings.ToLower(rawCT)
	switch {
	case strings.Contains(ct, "json"):
		out = append(out, extractJSON(body, sourceURL)...)
	case strings.Contains(ct, "multipart/form-data"):
		// 传原始大小写：boundary 是大小写敏感的，转小写会让分片全部对不上。
		out = append(out, extractMultipart(body, rawCT, sourceURL)...)
	case strings.Contains(ct, "x-www-form-urlencoded"):
		out = append(out, extractForm(body, sourceURL)...)
	default:
		// 没有 Content-Type 但形如 a=1&b=2：按表单处理（很多老接口就是这样）。
		if strings.Contains(body, "=") && !strings.Contains(body, "{") {
			out = append(out, extractForm(body, sourceURL)...)
		} else if strings.HasPrefix(strings.TrimSpace(body), "{") {
			out = append(out, extractJSON(body, sourceURL)...)
		}
	}
	// ⑤ 自定义请求头：值看起来像业务参数（token/id）的也记上，
	//    Authorization/Cookie 之外的头常被忽略，实际却是越权测试的入口。
	for k, vs := range headers {
		if k == "cookie" || k == "content-type" || k == "host" || k == "content-length" ||
			k == "accept" || k == "accept-encoding" || k == "accept-language" || k == "user-agent" ||
			k == "connection" || k == "referer" || k == "origin" {
			continue
		}
		for _, v := range vs {
			if strings.TrimSpace(v) == "" {
				continue
			}
			out = append(out, ParamSource{Name: k, Value: v, Source: "header",
				URL: sourceURL, Detail: "请求头 " + k, Extracted: true, confidence: 1})
		}
	}
	return dedupe(out)
}

// ParamSource 是解析结果（与 db.ParamSource 同形，避免 paramsrc 反向依赖 db）。
type ParamSource struct {
	Name       string
	Value      string
	Source     string
	URL        string
	Detail     string
	Inferred   bool
	JSFile     string
	Snippet    string
	Extracted  bool
	confidence int
	seen       bool
}

// DeriveFromDocs 用「参数名出现在哪份文档里」反推来源。
//
// 只在报文里找不到该参数时调用：命中文档 → 指向它；JS 文档带片段，便于操作员
// 点开核对。找不到就返回 false，交给模型的 inferred 路径。
func DeriveFromDocs(name string, docs []Doc) (ParamSource, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return ParamSource{}, false
	}
	for _, d := range docs {
		idx := indexName(d.Body, name)
		if idx < 0 {
			continue
		}
		src := classifyDoc(d)
		ps := ParamSource{Name: name, Source: src, URL: d.URL, Extracted: true, confidence: 1}
		switch src {
		case "js":
			ps.JSFile = d.URL
			ps.Snippet = snippetAt(d.Body, idx, len(name))
			ps.Detail = "脚本中引用该参数"
		case "json":
			ps.Detail = "响应 JSON 中出现该字段"
		case "form":
			ps.Detail = "页面表单中存在该字段"
		}
		return ps, true
	}
	return ParamSource{}, false
}

// classifyDoc 按 Content-Type / 扩展名判断文档类型，顺带决定参数位置枚举。
func classifyDoc(d Doc) string {
	ct := strings.ToLower(d.ContentType)
	u, _ := url.Parse(d.URL)
	p := strings.ToLower(u.Path)
	switch {
	case strings.Contains(ct, "javascript") || strings.HasSuffix(p, ".js"):
		return "js"
	case strings.Contains(ct, "json") || strings.HasSuffix(p, ".json"):
		return "json"
	default:
		return "form" // HTML 页面里的字段按表单算
	}
}

// indexName 找参数名的整词出现位置（前后不是字母数字下划线），避免 "id" 命中
// "valid" 这种把来源指错的情况。
func indexName(body, name string) int {
	if body == "" || name == "" {
		return -1
	}
	start := 0
	for {
		i := strings.Index(body[start:], name)
		if i < 0 {
			return -1
		}
		pos := start + i
		if wordBoundary(body, pos, len(name)) {
			return pos
		}
		start = pos + len(name)
	}
}

func wordBoundary(s string, pos, n int) bool {
	if pos > 0 {
		r := rune(s[pos-1])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			return false
		}
	}
	end := pos + n
	if end < len(s) {
		r := rune(s[end])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			return false
		}
	}
	return true
}

func snippetAt(body string, pos, n int) string {
	start := pos - 60
	if start < 0 {
		start = 0
	}
	end := pos + n + 60
	if end > len(body) {
		end = len(body)
	}
	s := body[start:end]
	// 片段压成一行：报告里一行代码比十行带缩进的更容易看。
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxSnippet {
		s = s[:maxSnippet]
	}
	return s
}

// ---- 报文解析 ----

func splitPacket(packet string) (head, body string, ok bool) {
	packet = strings.ReplaceAll(packet, "\r\n", "\n")
	packet = strings.TrimLeft(packet, "\n")
	if i := strings.Index(packet, "\n\n"); i >= 0 {
		return packet[:i], packet[i+2:], true
	}
	if strings.Contains(packet, "\n") {
		return packet, "", true
	}
	return "", "", false
}

func requestLine(head string) (method, target string) {
	line := strings.SplitN(head, "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", ""
	}
	switch strings.ToUpper(fields[0]) {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return strings.ToUpper(fields[0]), fields[1]
	}
	return "", ""
}

func parseHeaders(head string) map[string][]string {
	out := map[string][]string{}
	lines := strings.Split(head, "\n")
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		out[k] = append(out[k], strings.TrimSpace(v))
	}
	return out
}

func pathOnly(target string) string {
	if i := strings.IndexByte(target, '?'); i >= 0 {
		return target[:i]
	}
	return target
}

func pathSegments(path string) []string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) == 1 && segs[0] == "" {
		return nil
	}
	return segs
}

// looksLikeValue 判断一段路径是不是「值」而不是资源名：纯数字、UUID、长哈希。
func looksLikeValue(seg string) bool {
	if seg == "" || strings.Contains(seg, ".") {
		return false
	}
	if len(seg) >= 24 {
		return true
	}
	digits := 0
	for _, r := range seg {
		if unicode.IsDigit(r) {
			digits++
		}
	}
	return digits == len(seg)
}

func extractForm(body, sourceURL string) []ParamSource {
	var out []ParamSource
	for _, kv := range strings.Split(body, "&") {
		k, v, ok := strings.Cut(kv, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			continue
		}
		out = append(out, ParamSource{Name: k, Value: unescape(v), Source: "form", URL: sourceURL,
			Detail: "表单正文", Extracted: true, confidence: 3})
	}
	return out
}

func extractJSON(body, sourceURL string) []ParamSource {
	var v any
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &v); err != nil {
		return nil
	}
	var out []ParamSource
	var walk func(prefix string, node any)
	walk = func(prefix string, node any) {
		switch t := node.(type) {
		case map[string]any:
			for k, child := range t {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, child)
			}
		case []any:
			for _, child := range t {
				walk(prefix+"[]", child)
			}
		default:
			out = append(out, ParamSource{Name: lastKey(prefix), Value: toText(t), Source: "json", URL: sourceURL,
				Detail: "JSON 正文键 " + prefix, Extracted: true, confidence: 3})
		}
	}
	walk("", v)
	return out
}

// extractMultipart 解析 multipart 表单字段名与值（只取第一个 CRLF 之前的值片段）。
func extractMultipart(body, contentType, sourceURL string) []ParamSource {
	boundary := ""
	for _, part := range strings.Split(contentType, ";") {
		part = strings.TrimSpace(part)
		// 只对前缀做大小写不敏感判断，值本身原样取（boundary 区分大小写）。
		if strings.HasPrefix(strings.ToLower(part), "boundary=") {
			boundary = strings.Trim(strings.TrimSpace(part[len("boundary="):]), `"`)
		}
	}
	if boundary == "" {
		return nil
	}
	var out []ParamSource
	for _, chunk := range strings.Split(body, "--"+boundary) {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" || chunk == "--" {
			continue
		}
		head, val, ok := strings.Cut(chunk, "\n\n")
		if !ok {
			continue
		}
		name := ""
		for _, line := range strings.Split(head, "\n") {
			low := strings.ToLower(line)
			if strings.HasPrefix(low, "content-disposition:") {
				if i := strings.Index(low, `name="`); i >= 0 {
					rest := line[i+len(`name="`):]
					if j := strings.IndexByte(rest, '"'); j >= 0 {
						name = rest[:j]
					}
				}
			}
		}
		if name == "" {
			continue
		}
		v := strings.TrimSpace(val)
		// 文件字段的值是二进制/长文本，只留标记，避免把整个文件塞进台账。
		if strings.Contains(strings.ToLower(head), "filename=") {
			v = "[文件]"
		}
		if len(v) > 120 {
			v = v[:120] + "…"
		}
		out = append(out, ParamSource{Name: name, Value: v, Source: "form", URL: sourceURL,
			Detail: "multipart 表单字段", Extracted: true, confidence: 3})
	}
	return out
}

// dedupe 同名同源的只留信息最全的一条（confidence 高的先留）。
func dedupe(in []ParamSource) []ParamSource {
	best := map[string]ParamSource{}
	order := make([]string, 0, len(in))
	for _, p := range in {
		key := p.Source + "|" + p.Name
		if prev, ok := best[key]; ok {
			if p.confidence <= prev.confidence {
				continue
			}
		} else {
			order = append(order, key)
		}
		best[key] = p
	}
	out := make([]ParamSource, 0, len(best))
	for _, k := range order {
		out = append(out, best[k])
	}
	return out
}

func lastKey(prefix string) string {
	if i := strings.LastIndex(prefix, "."); i >= 0 {
		return prefix[i+1:]
	}
	prefix = strings.TrimSuffix(prefix, "[]")
	return prefix
}

func toText(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		if t == float64(int64(t)) {
			return itoa(int(t))
		}
		b, _ := json.Marshal(t)
		return string(b)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func unescape(s string) string {
	if v, err := url.QueryUnescape(s); err == nil {
		return v
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
