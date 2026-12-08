package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// 结构化复现过程（P0/P1）。
//
// 背景：报告里的「验证步骤」如果靠事后从 evidence 文本、报文字段去猜，遇到多步
// 利用链就会拼不全，甚至被模型补写成一段看似合理其实没发生过的过程。这里改成
// 让 agent 在 report_finding 落库的那一刻就把过程写下来：它刚执行完，最清楚哪一步
// 发了什么、目标回了什么。request/response 要求逐字取自真实收发，不做改写。
//
// P1 在此基础上再加一层：每条步骤按 method+path 顺序对到本漏洞已绑定的流量快照
// （finding_traffic_bindings），报告就能把「第 3 步」和它自己的那条报文放在一起，
// 而不是笼统地把所有报文堆在末尾。

// ReproStep is one ordered reproduction step. Request is the verbatim request the
// agent actually sent (raw HTTP packet, or the curl/shell command it ran);
// Response is the verbatim bytes the target returned, trimmed to the part that
// proves the point. Expected/Proves are one-line conclusions.
type ReproStep struct {
	Request    string `json:"request"`
	Response   string `json:"response,omitempty"`
	Expected   string `json:"expected,omitempty"`
	Proves     string `json:"proves,omitempty"`
	SnapshotID string `json:"snapshot_id,omitempty"` // 解析出的真实流量快照 ID
	Match      string `json:"match,omitempty"`       // request=按请求匹配 position=按顺序匹配
}

// Reproduction is the whole recipe: where the vuln is entered, what has to be
// true first, the ordered steps, and where the attack chain came from.
type Reproduction struct {
	// SchemaVersion 是结构版本。1=旧结构（只有骨架），2=补齐 poc/rationale/verification
	// 与参数来源的推断理由。空值按 1 处理，保证存量数据可解析。
	SchemaVersion int         `json:"schema_version,omitempty"`
	EntryPoint    string      `json:"entry_point,omitempty"`
	Prerequisites []string    `json:"prerequisites,omitempty"`
	Steps         []ReproStep `json:"steps,omitempty"`
	Provenance    string      `json:"provenance,omitempty"`
	// ParamSources 记录 POC 里每个参数的来源（R16）：来源请求/页面的 URL 与字段
	// 位置；给不出来源的必须显式标 inferred（无来源，模型推断）。操作员逐个复核，
	// 编造来源等同伪造证据。
	ParamSources []ParamSource `json:"param_sources,omitempty"`
	// POC 是把 steps 收敛成「一次可直接重放」的请求：方法、URL、关键头、body。
	// 它不替代证明报文（proof 快照才是唯一事实），只负责让人一眼看到往哪儿发。
	Poc PocBlock `json:"poc,omitempty"`
	// Rationale 回答「为什么是这个目标/接口/参数/载荷」，以及绕过与影响边界。
	// 报告只渲染这里写了的内容，缺项显示「未说明」，绝不代写。
	Rationale    RationaleBlock    `json:"rationale,omitempty"`
	Verification VerificationBlock `json:"verification,omitempty"`
}

// PocBlock 是一次可重放请求的结构化形态。
type PocBlock struct {
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// RationaleBlock 是 POC 的理由说明。四个 why 至少两项，impact 必填（B5 强校验）。
type RationaleBlock struct {
	WhyTarget   string   `json:"why_target,omitempty"`
	WhyEndpoint string   `json:"why_endpoint,omitempty"`
	WhyParam    string   `json:"why_param,omitempty"`
	WhyPayload  string   `json:"why_payload,omitempty"`
	Bypass      []string `json:"bypass,omitempty"`
	Impact      string   `json:"impact,omitempty"`
	Limitation  string   `json:"limitation,omitempty"`
}

// Filled 数出四个 why 里填了几个（B5 的「至少填 2 个」判据）。
func (r RationaleBlock) Filled() int {
	n := 0
	for _, s := range []string{r.WhyTarget, r.WhyEndpoint, r.WhyParam, r.WhyPayload} {
		if strings.TrimSpace(s) != "" {
			n++
		}
	}
	return n
}

// VerificationBlock 记录验证发生在什么环境、用哪个账号、什么时间窗、谁操作的。
type VerificationBlock struct {
	Env        string `json:"env,omitempty"`         // production|staging|lab
	AccountRef string `json:"account_ref,omitempty"` // 测试账号标识（不存口令）
	TimeWindow string `json:"time_window,omitempty"`
	Operator   string `json:"operator,omitempty"` // manual|agent
}

// ParamSource is one POC parameter's provenance. Source marks WHERE the value
// came from (form field / JSON key / JS variable / path param / query / cookie /
// header); URL points at the request or page it was read from. Inferred=true
// means no source exists and the value is the model's guess — rendered as
// 「无来源（模型推断）」 everywhere.
type ParamSource struct {
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Source   string `json:"source"`           // form|json|js|path|query|cookie|header
	URL      string `json:"url,omitempty"`    // 来源请求或页面的 URL
	Detail   string `json:"detail,omitempty"` // 位置补充：如「POST /api/login 响应 JSON 的 data.token」
	Inferred bool   `json:"inferred,omitempty"`
	// InferredReason 是「为什么给不出来源」的一句话解释（B5 起强制）。空白的
	// inferred 等于把复核责任推给读者，报告里无法区分「已知无来源」与「没查」。
	InferredReason string `json:"inferred_reason,omitempty"`
	// JSFile/Snippet 只在 source=js 时使用：脚本文件地址与命中片段。
	// 没有这两项，操作员点不开、也看不出参数是从哪段代码推出来的。
	JSFile  string `json:"js_file,omitempty"`
	Snippet string `json:"snippet,omitempty"`
	// Extracted=true 表示这条来源由平台从报文/流量自动解析得出，不是模型填的。
	Extracted bool `json:"extracted,omitempty"`
}

// Empty reports whether the reproduction carries nothing worth rendering.
func (r *Reproduction) Empty() bool {
	if r == nil {
		return true
	}
	if len(r.Steps) > 0 || strings.TrimSpace(r.EntryPoint) != "" {
		return false
	}
	if strings.TrimSpace(r.Provenance) != "" {
		return false
	}
	if len(r.ParamSources) > 0 || strings.TrimSpace(r.Poc.URL) != "" || r.Rationale.Filled() > 0 ||
		strings.TrimSpace(r.Rationale.Impact) != "" {
		return false
	}
	for _, p := range r.Prerequisites {
		if strings.TrimSpace(p) != "" {
			return false
		}
	}
	return true
}

// Normalize trims every field and drops steps that ended up carrying nothing.
func (r *Reproduction) Normalize() {
	if r == nil {
		return
	}
	r.EntryPoint = strings.TrimSpace(r.EntryPoint)
	r.Provenance = strings.TrimSpace(r.Provenance)
	r.Poc.Method = strings.ToUpper(strings.TrimSpace(r.Poc.Method))
	r.Poc.URL = strings.TrimSpace(r.Poc.URL)
	r.Poc.Body = strings.TrimSpace(r.Poc.Body)
	if len(r.Poc.Headers) > 0 {
		hd := make(map[string]string, len(r.Poc.Headers))
		for k, v := range r.Poc.Headers {
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			if k == "" || v == "" {
				continue
			}
			hd[k] = v
		}
		if len(hd) == 0 {
			hd = nil
		}
		r.Poc.Headers = hd
	}
	// 先取出 bypass 再整体替换：下面的字面量不含 Bypass，先替换就等于把它清空，
	// 「绕过说明」会永远消失（报告里这一栏一直空着，还查不出原因）。
	bypassIn := r.Rationale.Bypass
	r.Rationale = RationaleBlock{
		WhyTarget:   strings.TrimSpace(r.Rationale.WhyTarget),
		WhyEndpoint: strings.TrimSpace(r.Rationale.WhyEndpoint),
		WhyParam:    strings.TrimSpace(r.Rationale.WhyParam),
		WhyPayload:  strings.TrimSpace(r.Rationale.WhyPayload),
		Impact:      strings.TrimSpace(r.Rationale.Impact),
		Limitation:  strings.TrimSpace(r.Rationale.Limitation),
	}
	var bypass []string
	for _, b := range bypassIn {
		if b = strings.TrimSpace(b); b != "" {
			bypass = append(bypass, b)
		}
	}
	r.Rationale.Bypass = bypass
	r.Verification = VerificationBlock{
		Env:        strings.TrimSpace(r.Verification.Env),
		AccountRef: strings.TrimSpace(r.Verification.AccountRef),
		TimeWindow: strings.TrimSpace(r.Verification.TimeWindow),
		Operator:   strings.TrimSpace(r.Verification.Operator),
	}
	var pre []string
	for _, p := range r.Prerequisites {
		if p = strings.TrimSpace(p); p != "" {
			pre = append(pre, p)
		}
	}
	r.Prerequisites = pre
	steps := make([]ReproStep, 0, len(r.Steps))
	for _, st := range r.Steps {
		// P22：请求报文末尾的 \r\n\r\n 是头体分界，不能 TrimSpace 裁掉——
		// 裁掉后无 body 的 GET 就不完整了，报告层无法判定为可重放报文。
		st.Request = strings.TrimLeft(st.Request, " \t\r\n")
		st.Response = strings.TrimSpace(st.Response)
		st.Expected = strings.TrimSpace(st.Expected)
		st.Proves = strings.TrimSpace(st.Proves)
		if st.Request == "" && st.Response == "" && st.Expected == "" && st.Proves == "" {
			continue
		}
		steps = append(steps, st)
	}
	r.Steps = steps
	ps := make([]ParamSource, 0, len(r.ParamSources))
	for _, p := range r.ParamSources {
		p.Name = strings.TrimSpace(p.Name)
		p.Value = strings.TrimSpace(p.Value)
		p.URL = strings.TrimSpace(p.URL)
		p.Detail = strings.TrimSpace(p.Detail)
		p.Source = strings.ToLower(strings.TrimSpace(p.Source))
		p.InferredReason = strings.TrimSpace(p.InferredReason)
		p.JSFile = strings.TrimSpace(p.JSFile)
		p.Snippet = strings.TrimSpace(p.Snippet)
		if p.Name == "" && p.Value == "" {
			continue // 全空条目直接丢，不给报告留空行
		}
		ps = append(ps, p)
	}
	r.ParamSources = ps
}

// ValidateV2 是「判定那一刻」的结构契约（B5）。
//
// 为什么必须在这里卡：报告正文的每一节都要有一个可追溯的来源。四个 why 是
// 「为什么打这里」的唯一记录，impact 是「打成功了会怎样」的唯一记录；缺了它们，
// 报告只能由模型自由发挥——那正是要治的病。要求至少两项 why，是为了不把
// 「还不知道」逼成编造：两项是能说清的最小集合，剩下的写「未说明」。
//
// severity 低于 medium 的漏洞不强制（低危本身往往只是配置项，写不出四问），
// 但仍记录 schema_version=2，便于统计覆盖率。
func (r *Reproduction) ValidateV2(severity string) error {
	if r == nil {
		return nil
	}
	r.SchemaVersion = 2
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != "" && sev != "critical" && sev != "high" && sev != "medium" {
		return nil
	}
	var missing []string
	if r.Rationale.Filled() < 2 {
		missing = append(missing, fmt.Sprintf("rationale 的四个 why 至少填 2 个（当前 %d 个：why_target/why_endpoint/why_param/why_payload）", r.Rationale.Filled()))
	}
	if strings.TrimSpace(r.Rationale.Impact) == "" {
		missing = append(missing, "rationale.impact（利用成功会造成什么，不能只写「可导致漏洞」）")
	}
	if r.Poc.URL != "" && strings.TrimSpace(r.Poc.Method) == "" {
		missing = append(missing, "poc.method（填了 poc.url 就必须写请求方法）")
	}
	if len(missing) > 0 {
		return fmt.Errorf("复现档案不完整（reproduction v2）：%s", strings.Join(missing, "；"))
	}
	return nil
}

// NormalizeParamSources 校验并归一参数来源（R16）。name 必填、source 限枚举；
// 非推断条目必须给出 url 或 detail（操作员要能点到来源），推断条目清空 url——
// 「无来源（模型推断）」是台账语义，不留半个像来源的字段。
func (r *Reproduction) NormalizeParamSources() error {
	if r == nil {
		return nil
	}
	for i := range r.ParamSources {
		p := &r.ParamSources[i]
		// 归一在验证点自含：调用方可能没先走 Normalize（如直接校验来自 JSON 的入参）。
		p.Name = strings.TrimSpace(p.Name)
		p.Value = strings.TrimSpace(p.Value)
		p.URL = strings.TrimSpace(p.URL)
		p.Detail = strings.TrimSpace(p.Detail)
		p.Source = strings.ToLower(strings.TrimSpace(p.Source))
		p.InferredReason = strings.TrimSpace(p.InferredReason)
		p.JSFile = strings.TrimSpace(p.JSFile)
		p.Snippet = strings.TrimSpace(p.Snippet)
		if p.Name == "" {
			return fmt.Errorf("param_sources[%d].name 必填", i)
		}
		switch p.Source {
		case "form", "json", "js", "path", "query", "cookie", "header":
		default:
			return fmt.Errorf("param_sources[%d]（%s）.source 无效：%q（可选 form/json/js/path/query/cookie/header）", i, p.Name, p.Source)
		}
		if p.Inferred {
			p.URL = ""
			p.JSFile, p.Snippet = "", ""
			// B5：inferred 必须带理由。空白的 inferred 只说明「没填」，不说明
			// 「确实没有来源」——复核的人无法区分两者，台账就失去意义。
			if p.InferredReason == "" {
				return fmt.Errorf("param_sources[%d]（%s）标了 inferred 但没写 inferred_reason：请一句话说明为什么找不到来源（如「该值是爆破字典生成，无来源页面」），不要留空", i, p.Name)
			}
			continue
		}
		if p.Source == "js" && p.JSFile == "" {
			return fmt.Errorf("param_sources[%d]（%s）来源标为 js 但没给 js_file：请补脚本地址（如 /static/js/user.js），便于操作员点开核对", i, p.Name)
		}
		if p.URL == "" && p.Detail == "" {
			return fmt.Errorf("param_sources[%d]（%s）未给出来源：请补 url/detail，或置 inferred=true 标注为模型推断", i, p.Name)
		}
	}
	return nil
}

// HasParameterizedHTTPStep 判断 steps 里是否出现带参数的请求：URL 带 query 串
// （"?"），或请求头之后还有 body（表单/JSON）。R16 的硬校验用它判定
// param_sources 是否必须登记：有参数的 POC，操作员要能逐个复核来源；给不出来源
// 的参数显式 inferred=true。报文分隔按 CRLF 口径识别（原始 HTTP 是 \r\n）。
func (r *Reproduction) HasParameterizedHTTPStep() bool {
	if r == nil {
		return false
	}
	for _, s := range r.Steps {
		req := s.Request
		if req == "" {
			continue
		}
		if strings.Contains(req, "?") {
			return true
		}
		for _, sep := range []string{"\r\n\r\n", "\n\n"} {
			if k := strings.Index(req, sep); k >= 0 && strings.TrimSpace(req[k+len(sep):]) != "" {
				return true
			}
		}
	}
	return false
}

// ParseReproduction decodes a findings.reproduction column value. Empty input,
// "null" and "{}" all mean "not recorded" and return nil so callers fall back to
// the legacy reconstructed verification steps.
func ParseReproduction(raw string) *Reproduction {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" || raw == "{}" {
		return nil
	}
	var r Reproduction
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return nil
	}
	r.Normalize()
	if r.Empty() {
		return nil
	}
	return &r
}

// JSON marshals the reproduction for storage, returning nil when it is empty so
// the caller can store SQL NULL instead of an empty object.
func (r *Reproduction) JSON() []byte {
	if r.Empty() {
		return nil
	}
	r.Normalize()
	raw, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	return raw
}

// StepCount returns the number of usable steps.
func (r *Reproduction) StepCount() int {
	if r == nil {
		return 0
	}
	return len(r.Steps)
}

// ResolveReproSteps links each reproduction step to one of the finding's already
// bound traffic snapshots, and reports whether anything changed.
//
// Matching is deliberately conservative — a wrong link is worse than no link,
// because the report would then show a packet that does not belong to the step:
//
//  1. Parse the step's request into method+path (works for both a raw HTTP
//     request packet and a curl/shell command).
//  2. Walk the bindings in their recorded order from a moving cursor, so step 2
//     can never bind to a snapshot that sits before step 1. Agents list steps
//     chronologically, and bindings are stored in the order they were submitted,
//     so this is the same timeline.
//  3. Assign the first unused snapshot at-or-after the cursor whose method and
//     path both match.
//  4. If the request cannot be parsed (or nothing matches), fall back to plain
//     positional binding ONLY when the two lists are the same length — that is
//     the one case where "Nth step = Nth binding" is safe to assume.
func ResolveReproSteps(r *Reproduction, bindings []FindingTrafficBinding) bool {
	if r == nil || len(r.Steps) == 0 || len(bindings) == 0 {
		return false
	}
	ordered := append([]FindingTrafficBinding(nil), bindings...)
	sortBindingsByPosition(ordered)

	used := map[string]bool{}
	cursor := 0
	changed := false
	positionalOK := len(ordered) == len(r.Steps)

	for i := range r.Steps {
		st := &r.Steps[i]
		if st.SnapshotID != "" {
			for j, b := range ordered {
				if b.SnapshotID == st.SnapshotID {
					used[b.SnapshotID] = true
					if j >= cursor {
						cursor = j + 1
					}
					break
				}
			}
			continue
		}
		method, path := ParseStepRequest(st.Request)
		if method != "" && path != "" {
			for j := cursor; j < len(ordered); j++ {
				b := ordered[j]
				if used[b.SnapshotID] {
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(b.Snapshot.Method), method) {
					continue
				}
				if !sameRequestPath(path, b.Snapshot.URL) {
					continue
				}
				st.SnapshotID, st.Match = b.SnapshotID, "request"
				used[b.SnapshotID] = true
				cursor = j + 1
				changed = true
				break
			}
			if st.SnapshotID != "" {
				continue
			}
		}
		if positionalOK && cursor < len(ordered) && !used[ordered[cursor].SnapshotID] {
			st.SnapshotID, st.Match = ordered[cursor].SnapshotID, "position"
			used[ordered[cursor].SnapshotID] = true
			cursor++
			changed = true
		}
	}
	return changed
}

func sortBindingsByPosition(bs []FindingTrafficBinding) {
	for i := 1; i < len(bs); i++ {
		for j := i; j > 0; j-- {
			if bs[j-1].Position < bs[j].Position ||
				(bs[j-1].Position == bs[j].Position && bs[j-1].ID <= bs[j].ID) {
				break
			}
			bs[j-1], bs[j] = bs[j], bs[j-1]
		}
	}
}

var (
	reHTTPRequestLine = regexp.MustCompile(`^([A-Z]+)\s+(\S+)\s+HTTP/\d`)
	reURLInCommand    = regexp.MustCompile("https?://[^\\s\"'`;|)<>]+")
	reCurlMethod      = regexp.MustCompile(`(?:-X|--request)\s+([A-Za-z]+)`)
	reCurlWithBody    = regexp.MustCompile(`(?:^|\s)(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
)

// ParseStepRequest extracts the method and the URL path from a step's request
// text. The text is either a raw HTTP request packet ("GET /a?b=1 HTTP/1.1") or
// the curl/shell command the agent ran ("curl -X POST http://h/upload.php -F ...").
// Returns empty strings when nothing usable can be parsed, so the caller knows
// not to guess.
func ParseStepRequest(text string) (method, path string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", ""
	}
	// 1) Raw HTTP request packet.
	if line := firstNonEmptyLine(text); line != "" {
		if m := reHTTPRequestLine.FindStringSubmatch(line); m != nil {
			return strings.ToUpper(m[1]), pathOf(m[2])
		}
	}
	// 2) curl / shell command carrying a URL.
	m := reURLInCommand.FindString(text)
	if m == "" {
		return "", ""
	}
	method = "GET"
	if mm := reCurlMethod.FindStringSubmatch(text); mm != nil {
		method = strings.ToUpper(mm[1])
	} else if reCurlWithBody.MatchString(text) {
		method = "POST"
	}
	return method, pathOf(m)
}

// pathOf normalizes a request target or absolute URL down to its path, so
// "/upload.php" and "http://lab/upload.php" compare equal.
func pathOf(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		u, err := url.Parse(target)
		if err != nil {
			return ""
		}
		return cleanPath(u.Path)
	}
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	return cleanPath(target)
}

func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p
}

// sameRequestPath compares a step's path against a snapshot's URL path.
func sameRequestPath(stepPath, snapshotURL string) bool {
	sp := cleanPath(stepPath)
	snapPath := pathOf(snapshotURL)
	if snapPath == "" {
		return false
	}
	if strings.EqualFold(sp, snapPath) {
		return true
	}
	// Snapshot URLs sometimes carry a trailing slash or an extra prefix
	// (http://host:8080/pikachu/vul/x.php); accept a suffix match on segment
	// boundaries so the real endpoint still resolves.
	return strings.HasSuffix(strings.ToLower(snapPath), strings.ToLower(sp)) &&
		len(snapPath) > len(sp) &&
		snapPath[len(snapPath)-len(sp)-1] == '/'
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

// storeReproductionTx persists the structured reproduction inside the finding's
// own transaction, resolving every step onto the snapshots bound in that same
// transaction first. An empty reproduction leaves the column untouched: a later
// re-report that omits the recipe must not wipe a good one.
func storeReproductionTx(tx *sql.Tx, findingID int64, repro *Reproduction, bindings []FindingTrafficBinding) (bool, error) {
	if findingID <= 0 || repro.Empty() {
		return false, nil
	}
	ResolveReproSteps(repro, bindings)
	raw := repro.JSON()
	if len(raw) == 0 {
		return false, nil
	}
	res, err := tx.Exec(`UPDATE findings SET reproduction = $2::jsonb WHERE id = $1`, findingID, string(raw))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// GetFindingReproduction loads a finding's structured reproduction (nil when it
// was never recorded).
func (d *DB) GetFindingReproduction(ctx context.Context, findingID int64) (*Reproduction, error) {
	var raw string
	err := d.QueryRowContext(ctx, `SELECT COALESCE(reproduction::text, '') FROM findings WHERE id=$1`, findingID).Scan(&raw)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return ParseReproduction(raw), nil
}

// ReResolveFindingReproduction re-links a stored reproduction to the finding's
// current bindings. Used after traffic is bound later (bind_finding_traffic,
// manual link in the UI): the steps were recorded before those packets existed,
// so their snapshot links have to be filled in now.
func (d *DB) ReResolveFindingReproduction(ctx context.Context, findingID int64) error {
	repro, err := d.GetFindingReproduction(ctx, findingID)
	if err != nil || repro == nil || len(repro.Steps) == 0 {
		return err
	}
	traffic, err := d.GetFindingTraffic(ctx, findingID)
	if err != nil || traffic == nil || len(traffic.Bindings) == 0 {
		return err
	}
	if !ResolveReproSteps(repro, traffic.Bindings) {
		return nil
	}
	raw := repro.JSON()
	if len(raw) == 0 {
		return nil
	}
	_, err = d.ExecContext(ctx, `UPDATE findings SET reproduction = $2::jsonb WHERE id = $1`, findingID, string(raw))
	return err
}
