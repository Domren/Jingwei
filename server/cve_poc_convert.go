package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// CVE PoC 采集的模板转换：把 GitHub 上的 nuclei / xray / afrog / Markdown POC
// 统一成精卫可直接执行的 nuclei YAML。

type nucClass struct {
	CVEID []string `yaml:"cve-id,omitempty"`
	CWEID []string `yaml:"cwe-id,omitempty"`
}

type nucInfo struct {
	Name           string   `yaml:"name"`
	Author         string   `yaml:"author,omitempty"`
	Severity       string   `yaml:"severity"`
	Description    string   `yaml:"description,omitempty"`
	Reference      []string `yaml:"reference,omitempty"`
	Tags           []string `yaml:"tags,omitempty"`
	Classification nucClass `yaml:"classification,omitempty"`
}

// cvePocClass 返回写入 YAML 的 classification 段：把 CVE 编号写进模板本身，
// 否则 pocparse.Parse 解析出的 cve_id 为空，POC 库只能靠标签猜编号。
func cvePocClass(cveID string) nucClass {
	id := strings.ToUpper(strings.TrimSpace(cveID))
	if id == "" {
		return nucClass{}
	}
	return nucClass{CVEID: []string{id}}
}

type nucMatcher struct {
	Type   string   `yaml:"type"`
	Status []int    `yaml:"status,omitempty"`
	Words  []string `yaml:"words,omitempty"`
	Regex  []string `yaml:"regex,omitempty"`
	Part   string   `yaml:"part,omitempty"`
}

type nucReq struct {
	Method            []string          `yaml:"method,omitempty"`
	Path              []string          `yaml:"path,omitempty"`
	Headers           map[string]string `yaml:"headers,omitempty"`
	Body              string            `yaml:"body,omitempty"`
	Raw               []string          `yaml:"raw,omitempty"`
	MatchersCondition string            `yaml:"matchers-condition,omitempty"`
	Matchers          []nucMatcher      `yaml:"matchers,omitempty"`
}

type nucTpl struct {
	ID   string   `yaml:"id"`
	Info nucInfo  `yaml:"info"`
	HTTP []nucReq `yaml:"http"`
}

var (
	reCvePocFence   = regexp.MustCompile("(?s)```([^\n`]*)\n(.*?)```")
	reCvePocHTTPReq = regexp.MustCompile(`(?i)^(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s+(\S+)\s+HTTP/[0-9.]+`)
	reCvePocFOV     = regexp.MustCompile("(?s)##\\s*(?:网络测绘|fofa|FOFA|测绘|指纹)\\s*```[^\n]*\n(.*?)```")
	reCvePocFOVLit  = regexp.MustCompile(`(?:app|title|body|header|icon_hash)\s*=\s*"([^"]+)"`)
	reCvePocResp    = regexp.MustCompile("(?s)HTTP/1\\.[01]\\s+(\\d{3})[^\n]*\n(.*?)(?:```|\\z)")
	reCvePocWord    = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_./:=+-]{5,40}|[\x{4e00}-\x{9fa5}]{3,20}`)
	reCvePocStatus  = regexp.MustCompile(`response\.status\s*==\s*(\d{3})`)
	reCvePocBodyHas = regexp.MustCompile(`response\.body\.b?contains\(\s*b?"([^"]{2,120})"\s*\)`)
	reCvePocBodyRx  = regexp.MustCompile(`response\.body\.b?matches\(\s*b?"([^"]{2,120})"\s*\)`)
	reCvePocHdrHas  = regexp.MustCompile(`response\.headers\["([^"]+)"\]\.contains\(\s*"([^"]{2,120})"\s*\)`)
)

var cvePocDropHeaders = map[string]bool{
	"host": true, "accept-encoding": true, "connection": true,
	"content-length": true, "proxy-connection": true,
}

var cvePocGenericWords = map[string]bool{
	"content-type": true, "application": true, "text/html": true, "text/plain": true,
	"server": true, "location": true, "set-cookie": true, "cache-control": true,
	"connection": true, "date": true, "content-length": true,
	"漏洞描述": true, "影响版本": true, "利用步骤": true, "验证方法": true, "网络测绘": true,
}

func cvePocID(cveID, seed string) string {
	h := sha256.Sum256([]byte(seed))
	base := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(cveID), "_", "-"))
	// cveID 本身通常已带 "CVE-" 前缀，避免拼出 cve-cve-2026-xxxx 这种双前缀。
	base = strings.TrimPrefix(base, "cve-")
	if base == "" {
		return fmt.Sprintf("cve-%s", hex.EncodeToString(h[:])[:8])
	}
	return fmt.Sprintf("cve-%s-%s", base, hex.EncodeToString(h[:])[:8])
}

func cvePocSeverity(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "critical"), strings.Contains(s, "严重"):
		return "critical"
	case strings.Contains(s, "high"), strings.Contains(s, "高危"):
		return "high"
	case strings.Contains(s, "medium"), strings.Contains(s, "中危"):
		return "medium"
	case strings.Contains(s, "low"), strings.Contains(s, "低危"):
		return "low"
	case strings.Contains(s, "info"), strings.Contains(s, "信息"):
		return "info"
	}
	return "high"
}

func cvePocMarshal(t nucTpl) ([]byte, error) {
	return yaml.Marshal(t)
}

// cvePocExprMatchers 把 xray/afrog 的 expression 翻译成 nuclei matchers。
func cvePocExprMatchers(expr string) []nucMatcher {
	var out []nucMatcher
	if m := reCvePocStatus.FindStringSubmatch(expr); len(m) == 2 {
		if code, err := strconv.Atoi(m[1]); err == nil && code > 0 {
			out = append(out, nucMatcher{Type: "status", Status: []int{code}})
		}
	}
	for _, w := range reCvePocBodyHas.FindAllStringSubmatch(expr, -1) {
		out = append(out, nucMatcher{Type: "word", Words: []string{w[1]}})
	}
	for _, rx := range reCvePocBodyRx.FindAllStringSubmatch(expr, -1) {
		out = append(out, nucMatcher{Type: "regex", Regex: []string{rx[1]}})
	}
	for _, h := range reCvePocHdrHas.FindAllStringSubmatch(expr, -1) {
		out = append(out, nucMatcher{Type: "word", Words: []string{h[2]}, Part: "header"})
	}
	return out
}

type xrayRule struct {
	Request struct {
		Method  string            `yaml:"method"`
		Path    string            `yaml:"path"`
		Headers map[string]string `yaml:"headers"`
		Body    string            `yaml:"body"`
	} `yaml:"request"`
	Expression string         `yaml:"expression"`
	Output     map[string]any `yaml:"output"`
}

type xrayDoc struct {
	Name       string              `yaml:"name"`
	Rules      map[string]xrayRule `yaml:"rules"`
	Expression string              `yaml:"expression"`
	Detail     struct {
		Author string   `yaml:"author"`
		Links  []string `yaml:"links"`
	} `yaml:"detail"`
}

type afrogDoc struct {
	ID   string `yaml:"id"`
	Info struct {
		Name      string   `yaml:"name"`
		Author    string   `yaml:"author"`
		Severity  string   `yaml:"severity"`
		Reference []string `yaml:"reference"`
	} `yaml:"info"`
	Rules []struct {
		Method     string            `yaml:"method"`
		Path       string            `yaml:"path"`
		Headers    map[string]string `yaml:"headers"`
		Body       string            `yaml:"body"`
		Expression string            `yaml:"expression"`
	} `yaml:"rules"`
}

func cvePocBaseURLPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if strings.HasPrefix(p, "{{") || strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		return p
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "{{BaseURL}}" + p
}

// cvePocFromXray 只接受单步、无变量传递的规则（多步有 output 的会失真，直接跳过）。
func cvePocFromXray(content []byte, cveID string) ([]byte, bool) {
	var doc xrayDoc
	if err := yaml.Unmarshal(content, &doc); err != nil || len(doc.Rules) != 1 {
		return nil, false
	}
	if strings.Contains(string(content), "output:") || strings.Contains(doc.Expression, "{{") {
		return nil, false
	}
	var rule xrayRule
	for _, r := range doc.Rules {
		rule = r
	}
	matchers := cvePocExprMatchers(rule.Expression)
	if len(matchers) == 0 {
		return nil, false
	}
	title := strings.TrimSpace(strings.TrimPrefix(doc.Name, "poc-yaml-"))
	if title == "" {
		title = cveID
	}
	tpl := nucTpl{
		ID: cvePocID(cveID, "xray:"+doc.Name+rule.Request.Path),
		Info: nucInfo{
			Name: title, Author: doc.Detail.Author, Severity: "high",
			Description: "由 xray POC 转换（CVE PoC 采集）",
			Reference:   doc.Detail.Links, Tags: []string{"cve-poc", strings.ToLower(cveID)},
			Classification: cvePocClass(cveID),
		},
		HTTP: []nucReq{{
			Method:            []string{strings.ToUpper(orDefault(rule.Request.Method, "GET"))},
			Path:              []string{cvePocBaseURLPath(rule.Request.Path)},
			Headers:           rule.Request.Headers,
			Body:              rule.Request.Body,
			MatchersCondition: "and",
			Matchers:          matchers,
		}},
	}
	b, err := cvePocMarshal(tpl)
	if err != nil {
		return nil, false
	}
	return b, true
}

func cvePocFromAfrog(content []byte, cveID string) ([]byte, bool) {
	var doc afrogDoc
	if err := yaml.Unmarshal(content, &doc); err != nil || len(doc.Rules) != 1 {
		return nil, false
	}
	r := doc.Rules[0]
	matchers := cvePocExprMatchers(r.Expression)
	if len(matchers) == 0 {
		return nil, false
	}
	title := strings.TrimSpace(doc.Info.Name)
	if title == "" {
		title = strings.TrimSpace(doc.ID)
	}
	if title == "" {
		title = cveID
	}
	tpl := nucTpl{
		ID: cvePocID(cveID, "afrog:"+doc.ID+r.Path),
		Info: nucInfo{
			Name: title, Author: doc.Info.Author, Severity: cvePocSeverity(doc.Info.Severity),
			Description: "由 afrog POC 转换（CVE PoC 采集）",
			Reference:   doc.Info.Reference, Tags: []string{"cve-poc", strings.ToLower(cveID)},
			Classification: cvePocClass(cveID),
		},
		HTTP: []nucReq{{
			Method:            []string{strings.ToUpper(orDefault(r.Method, "GET"))},
			Path:              []string{cvePocBaseURLPath(r.Path)},
			Headers:           r.Headers,
			Body:              r.Body,
			MatchersCondition: "and",
			Matchers:          matchers,
		}},
	}
	b, err := cvePocMarshal(tpl)
	if err != nil {
		return nil, false
	}
	return b, true
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// cvePocFromMarkdown 从 Markdown 里提取 PoC 请求，转成 nuclei 模板。
// 支持代码块里的原始 HTTP 请求与 curl 命令；只有状态码判据时标记 Weak（入库但默认停用）。
func cvePocFromMarkdown(content []byte, cveID string) []cvePocCandidate {
	text := string(content)
	title := cveID
	if i := strings.Index(text, "\n"); i > 0 {
		first := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text[:i]), "#"))
		if first != "" {
			title = first
		}
	}
	fov := ""
	if m := reCvePocFOV.FindStringSubmatch(text); len(m) == 2 {
		fov = m[1]
	}
	// 判据关键字优先级：响应示例 > fofa 指纹 > 文本里的 "xxx" in response.text
	words := []string{}
	if rm := reCvePocResp.FindStringSubmatch(text); len(rm) == 3 {
		for _, w := range reCvePocWord.FindAllString(rm[2], -1) {
			if !cvePocGenericWords[strings.ToLower(w)] && len(words) < 3 {
				words = append(words, w)
			}
		}
	}
	if len(words) == 0 && fov != "" {
		for _, fv := range reCvePocFOVLit.FindAllStringSubmatch(fov, -1) {
			if len(fv[1]) >= 4 && len(fv[1]) <= 60 && len(words) < 2 {
				words = append(words, fv[1])
			}
		}
	}
	if len(words) == 0 {
		words = cvePocScriptWords(text)
	}

	var out []cvePocCandidate
	for _, f := range reCvePocFence.FindAllStringSubmatch(text, -1) {
		block := strings.TrimSpace(f[2])
		if block == "" || len(block) > 16000 {
			continue
		}
		if strings.Contains(strings.ToLower(block), "curl ") {
			for _, cm := range reCvePocCurl.FindAllStringSubmatch(block, -1) {
				if req, ok := cvePocParseCurl(cm[1]); ok {
					if c, ok := cvePocBuildReqTemplate(req, cveID, title, "markdown-curl", words); ok {
						out = append(out, c)
					}
				}
			}
			if len(out) >= 2 {
				break
			}
			continue
		}
		lines := strings.Split(block, "\n")
		m := reCvePocHTTPReq.FindStringSubmatch(strings.TrimSpace(lines[0]))
		if len(m) != 3 {
			continue
		}
		method, path := strings.ToUpper(m[1]), m[2]
		raw := []string{method + " " + path + " HTTP/1.1", "Host: {{Hostname}}"}
		body := []string{}
		inBody := false
		for _, ln := range lines[1:] {
			if !inBody {
				if strings.TrimSpace(ln) == "" {
					inBody = true
					continue
				}
				if i := strings.Index(ln, ":"); i > 0 {
					k := strings.ToLower(strings.TrimSpace(ln[:i]))
					if cvePocDropHeaders[k] {
						continue
					}
					raw = append(raw, strings.TrimSpace(ln[:i])+": "+strings.TrimSpace(ln[i+1:]))
				}
			} else {
				body = append(body, ln)
			}
		}
		if len(body) > 0 {
			raw = append(raw, "")
			raw = append(raw, body...)
		}
		if c, ok := cvePocBuildReqTemplate(cvePocReq{Method: method, Path: path, Raw: raw}, cveID, title, "markdown", words); ok {
			out = append(out, c)
		}
		if len(out) >= 2 {
			break
		}
	}
	if len(out) == 0 {
		// 代码块之外直接贴着 curl / 原始请求 / python 调用的情况
		out = append(out, cvePocFromScript(content, cveID, title)...)
	}
	return out
}
