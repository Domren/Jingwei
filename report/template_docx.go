package report

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
)

// TemplateDOCXInput is the data used to fill the user-supplied DOCX template.
type TemplateDOCXInput struct {
	ReportName  string
	GeneratedAt time.Time
	Findings    []*db.DBFinding
	// HostLines is kept for API compatibility but no longer used: the summary
	// table is filled with concrete URLs extracted from each finding.
	HostLines []string
}

//go:embed templates/vulnerability-report.docx
var DefaultTemplateDOCX []byte

var (
	reWText     = regexp.MustCompile(`<w:t(?: [^>]*)?>(.*?)</w:t>`)
	reParaBlock = regexp.MustCompile(`(?s)<w:p\b[^>]*>.*?</w:p>`)
	reURLInText = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `）)]+`)
	// 名称/简要描述里的流程注记不是内容本身，导出时剔除。
	reProcessNote   = regexp.MustCompile(`\s*[（(][^）)]*(?:finding|Finding|报文|已核实|traffic_count|探索节点)[^）)]*[）)][\s。.;；]*$`)
	reProcessPrefix = regexp.MustCompile(`^(?:证据交接确认|复测确认|验证确认)[:：]\s*`)
)

// textOf returns the visible text of a paragraph block.
func textOf(block string) string {
	parts := reWText.FindAllStringSubmatch(block, -1)
	var b strings.Builder
	for _, m := range parts {
		b.WriteString(m[1])
	}
	return b.String()
}

// ReplaceTextInBlock replaces the text of the <w:t> whose content equals old
// with new text. If not found, returns the block unchanged.
func replaceTextExact(block, old, newText string) string {
	pat := regexp.MustCompile(`(<w:t(?: [^>]*)?>)` + regexp.QuoteMeta(old) + `(</w:t>)`)
	return pat.ReplaceAllString(block, "${1}"+docxEscape(newText)+"${2}")
}

// setParagraphText replaces ALL <w:t> content in the first matching paragraph
// with a single escaped text node, keeping the paragraph/run properties.
func setFirstParagraphText(block, marker, newText string) string {
	paras := reParaBlock.FindAllString(block, -1)
	for _, p := range paras {
		if strings.Contains(textOf(p), marker) {
			loc := reWText.FindStringIndex(p)
			if loc == nil {
				continue
			}
			out := p[:loc[0]] + "<w:t xml:space=\"preserve\">" + docxEscape(newText) + "</w:t>" + p[loc[1]:]
			rest := out[loc[0]+len("<w:t xml:space=\"preserve\">"+docxEscape(newText)+"</w:t>"):]
			rest = reWText.ReplaceAllString(rest, "")
			out = out[:loc[0]+len("<w:t xml:space=\"preserve\">"+docxEscape(newText)+"</w:t>")] + rest
			return strings.Replace(block, p, out, 1)
		}
	}
	return block
}

func templateSeverityLabel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "待评估"
	}
}

// stripProcessNotes removes workflow annotations that are not part of a
// vulnerability name or its brief description.
func stripProcessNotes(s string) string {
	n := strings.TrimSpace(s)
	for i := 0; i < 4; i++ {
		next := reProcessNote.ReplaceAllString(n, "")
		if next == n {
			break
		}
		n = strings.TrimSpace(next)
	}
	return strings.TrimSpace(reProcessPrefix.ReplaceAllString(n, ""))
}

// plainBrief turns a stored summary into a single clean line. The report body
// only carries the brief description, never the long Markdown report.
func plainBrief(s string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, line := range lines {
		t := strings.TrimSpace(line)
		t = strings.TrimPrefix(t, "### ")
		t = strings.TrimPrefix(t, "## ")
		t = strings.TrimPrefix(t, "# ")
		t = strings.TrimPrefix(t, "- ")
		t = strings.ReplaceAll(t, "**", "")
		t = strings.ReplaceAll(t, "`", "")
		lines[i] = t
	}
	return stripProcessNotes(strings.TrimSpace(strings.Join(lines, " ")))
}

// findingDesc returns ONLY the finding's brief description (summary). Long
// report bodies and raw evidence are deliberately excluded.
func findingDesc(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	if s := plainBrief(f.Summary); s != "" {
		return s
	}
	if s := plainBrief(f.Name); s != "" {
		return s
	}
	return "（该发现暂无简要描述）"
}

// findingSteps mirrors the steps shown on the platform's 发现详情页: each
// structured reproduction step is rendered with its request, response,
// expectation and proof. The raw packets are copied verbatim (no synthesis).
func findingSteps(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	var b strings.Builder
	if f.Reproduction != nil && len(f.Reproduction.Steps) > 0 {
		for i, step := range f.Reproduction.Steps {
			fmt.Fprintf(&b, "步骤 %d\n", i+1)
			if expected := strings.TrimSpace(step.Expected); expected != "" {
				fmt.Fprintf(&b, "预期：%s\n", expected)
			}
			if proves := strings.TrimSpace(step.Proves); proves != "" {
				fmt.Fprintf(&b, "证明：%s\n", proves)
			}
			if req := strings.TrimSpace(step.Request); req != "" {
				b.WriteString("请求：\n" + truncateForTemplate(req, 8000) + "\n")
			}
			if resp := strings.TrimSpace(step.Response); resp != "" {
				b.WriteString("响应：\n" + truncateForTemplate(resp, 8000) + "\n")
			}
			b.WriteString("\n")
		}
	}
	if b.Len() == 0 {
		if req := strings.TrimSpace(f.HTTPRequest); req != "" {
			b.WriteString("请求：\n" + truncateForTemplate(req, 8000) + "\n")
		}
		if resp := strings.TrimSpace(f.HTTPResponse); resp != "" {
			b.WriteString("响应：\n" + truncateForTemplate(resp, 8000) + "\n")
		}
	}
	if b.Len() == 0 {
		if e := firstEvidenceLine(f.Evidence); e != "" {
			b.WriteString("证据：\n" + e + "\n")
		}
	}
	if b.Len() == 0 {
		b.WriteString("（暂无复现步骤）")
	}
	return strings.TrimRight(b.String(), "\n")
}

func truncateForTemplate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + " …（已截断）"
}

// ---------------------------------------------------------------------------
// 漏洞验证：按发现详情页的样式渲染为「步骤卡片」。
// 每个步骤一张带边框的卡片：步骤序号 + 预期/证明，随后是「请求」「响应」
// 两个等宽字体的灰色代码块。不再把步骤拼成一段纯文字。
// ---------------------------------------------------------------------------

const (
	stepCardBorder = "D9D9D9"
	stepCardAccent = "2F2F2F"
	stepCodeFill   = "F5F5F5"
	stepCodeFont   = "Consolas"
	stepCodeSize   = 16 // half-points → 8pt
	stepMaxLines   = 160
)

type stepCard struct {
	expected    string
	proves      string
	request     string
	response    string
	reqMissing  bool
	respMissing bool
}

// findingStepCards collects the data shown in the verification cards.
// Structured reproduction steps win; the finding's raw request/response is
// used when the reproduction carries no steps. Every packet that reaches the
// document is a readable HTTP message — prose summaries are dropped.
func findingStepCards(f *db.DBFinding) []stepCard {
	if f == nil {
		return nil
	}
	var cards []stepCard
	if f.Reproduction != nil {
		for _, s := range f.Reproduction.Steps {
			wantReq := strings.TrimSpace(s.Request) != ""
			wantResp := strings.TrimSpace(s.Response) != ""
			if !wantReq && !wantResp {
				continue
			}
			req, resp := stepPackets(f, s)
			cards = append(cards, stepCard{
				expected:    strings.TrimSpace(s.Expected),
				proves:      strings.TrimSpace(s.Proves),
				request:     truncateForTemplate(req, 16000),
				response:    truncateForTemplate(resp, 16000),
				reqMissing:  wantReq && req == "",
				respMissing: wantResp && resp == "",
			})
		}
	}
	if len(cards) == 0 {
		req := strings.TrimSpace(f.HTTPRequest)
		resp := strings.TrimSpace(f.HTTPResponse)
		if !readableHTTPRequest(req) {
			req = ""
		}
		if !readableHTTPResponse(resp) {
			resp = ""
		}
		if req != "" || resp != "" {
			cards = append(cards, stepCard{
				request:  truncateForTemplate(req, 8000),
				response: truncateForTemplate(resp, 8000),
			})
		}
	}
	if len(cards) == 0 {
		if e := firstEvidenceLine(f.Evidence); e != "" {
			cards = append(cards, stepCard{proves: e})
		}
	}
	return cards
}

var (
	reHTTPRequestLine = regexp.MustCompile(`^[A-Z]{3,10}\s+\S+\s+HTTP/\d(?:\.\d)?$`)
	reHTTPStatusLine  = regexp.MustCompile(`^HTTP/\d(?:\.\d)?\s+\d{3}(?:\s+[A-Za-z][A-Za-z0-9 _-]*)?$`)
	reHTTPHeaderLine  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*:[ \t]*\S`)
)

// readableHTTPPacket reports whether s is a real, human-readable HTTP message.
// A generated prose summary such as
// "HTTP/1.1 500 Configuration Error（text/html；...）" fails the status-line and
// header checks, so it can never be rendered as a packet.
func readableHTTPPacket(s, kind string) bool {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if s == "" || strings.ContainsRune(s, 0) {
		return false
	}
	lines := strings.Split(s, "\n")
	head := strings.TrimSpace(lines[0])
	if kind == "response" {
		if !reHTTPStatusLine.MatchString(head) {
			return false
		}
	} else if !reHTTPRequestLine.MatchString(head) {
		return false
	}
	if len(lines) == 1 {
		if kind != "response" {
			return true
		}
		// 单行响应只接受标准 reason phrase，避免把「HTTP/1.1 500 配置错误」这类
		// 中文摘要当成报文。
		fields := strings.Fields(head)
		if len(fields) < 2 {
			return false
		}
		code, err := strconv.Atoi(fields[1])
		if err != nil {
			return false
		}
		reason := strings.Join(fields[2:], " ")
		return reason == "" || reason == http.StatusText(code)
	}
	second := strings.TrimSpace(lines[1])
	if second == "" {
		return true
	}
	return reHTTPHeaderLine.MatchString(second)
}

func readableHTTPRequest(s string) bool  { return readableHTTPPacket(s, "request") }
func readableHTTPResponse(s string) bool { return readableHTTPPacket(s, "response") }

func requestPathOf(raw string) string {
	target := requestTarget(raw)
	if target == "" {
		return ""
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		if u, err := url.Parse(target); err == nil {
			return u.EscapedPath()
		}
	}
	if i := strings.IndexByte(target, '?'); i >= 0 {
		return target[:i]
	}
	return target
}

func snapshotPathOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.EscapedPath()
}

func packetPathOf(p db.FindingEvidencePacket) string {
	if v := requestPathOf(p.HTTPRequest); v != "" {
		return v
	}
	return snapshotPathOf(p.Snapshot.URL)
}

// stepPackets resolves the packets shown for one reproduction step: the step's
// own packet when it is readable, otherwise the finding's hydrated evidence for
// the same endpoint, then the finding-level capture, then a bound snapshot head.
// Anything that is still not a readable HTTP message is left empty so the
// renderer can say it was not captured instead of showing a summary.
func stepPackets(f *db.DBFinding, step db.ReproStep) (string, string) {
	req := strings.TrimSpace(step.Request)
	resp := strings.TrimSpace(step.Response)
	if readableHTTPRequest(req) && readableHTTPResponse(resp) {
		return req, resp
	}
	stepPath := requestPathOf(req)

	for _, p := range f.EvidencePackets {
		if stepPath != "" && packetPathOf(p) != stepPath {
			continue
		}
		if !readableHTTPRequest(req) && readableHTTPRequest(p.HTTPRequest) {
			req = strings.TrimSpace(p.HTTPRequest)
		}
		if !readableHTTPResponse(resp) && readableHTTPResponse(p.HTTPResponse) {
			resp = strings.TrimSpace(p.HTTPResponse)
		}
		if readableHTTPRequest(req) && readableHTTPResponse(resp) {
			return req, resp
		}
	}

	fReq := strings.TrimSpace(f.HTTPRequest)
	fResp := strings.TrimSpace(f.HTTPResponse)
	if stepPath == "" || requestPathOf(fReq) == stepPath {
		if !readableHTTPRequest(req) && readableHTTPRequest(fReq) {
			req = fReq
		}
		if !readableHTTPResponse(resp) && readableHTTPResponse(fResp) {
			resp = fResp
		}
	}
	if readableHTTPRequest(req) && readableHTTPResponse(resp) {
		return req, resp
	}

	for _, b := range f.TrafficBindings {
		sn := b.Snapshot
		if stepPath != "" && snapshotPathOf(sn.URL) != stepPath {
			continue
		}
		if !readableHTTPRequest(req) && readableHTTPRequest(sn.ReqHead) {
			req = strings.TrimSpace(sn.ReqHead)
		}
		if !readableHTTPResponse(resp) && readableHTTPResponse(sn.RespHead) {
			resp = strings.TrimSpace(sn.RespHead)
		}
		if readableHTTPRequest(req) && readableHTTPResponse(resp) {
			break
		}
	}
	if !readableHTTPRequest(req) {
		req = ""
	}
	if !readableHTTPResponse(resp) {
		resp = ""
	}
	return req, resp
}

// docxCellParagraph 渲染表格单元格里的一个段落（小字号，允许换行）。
func docxCellParagraph(text string) string {
	rPr := `<w:rFonts w:ascii="微软雅黑" w:hAnsi="微软雅黑" w:eastAsia="微软雅黑"/>` +
		`<w:color w:val="262626"/><w:sz w:val="18"/><w:szCs w:val="18"/>`
	return `<w:p><w:pPr><w:spacing w:before="20" w:after="20" w:line="240" w:lineRule="auto"/><w:rPr>` +
		rPr + `</w:rPr></w:pPr><w:r><w:rPr>` + rPr +
		`</w:rPr><w:t xml:space="preserve">` + docxEscape(text) + `</w:t></w:r></w:p>`
}

// docxAppendix 渲染「未通过校验的发现」附录。
//
// 每条只写三件事：是什么、地址、为什么没进正文。不写利用细节——附录的作用是
// 让读者知道「还有这些没定论」，不是给一份不可复现的操作指南。
func docxAppendix(items []*db.DBFinding) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(docxHeadingParagraph("附录 A 未通过准入校验的发现（不构成交付结论）"))
	b.WriteString(docxSmallLabel("以下发现缺少可交付的证据，未纳入正文。处理建议：补齐证明报文后重新导出，或标记为误报。"))
	rows := make([][]string, 0, len(items))
	for _, f := range items {
		verdictLabel := "未验证"
		if f.EvidenceVerdict == "refuted" {
			verdictLabel = "已排除"
		} else if f.EvidenceVerdict == "" {
			verdictLabel = "未判定（存量）"
		}
		reason := strings.TrimSpace(f.EvidenceVerdictReason)
		if reason == "" {
			reason = "缺少可重放的证明报文"
		}
		rows = append(rows, []string{
			vulnNameOnly(f),
			templateSeverityLabel(f.Severity),
			f.AssetURL,
			verdictLabel + "：" + reason,
		})
	}
	b.WriteString(docxTable([]string{"发现", "等级", "地址", "结论与缺口"}, rows, []int{2200, 700, 2300, 3100}))
	return b.String()
}

// docxHeadingParagraph 渲染一个加粗小标题段落（附录用）。
func docxHeadingParagraph(text string) string {
	rPr := `<w:rFonts w:ascii="微软雅黑" w:hAnsi="微软雅黑" w:eastAsia="微软雅黑"/><w:b/>` +
		`<w:color w:val="262626"/><w:sz w:val="22"/><w:szCs w:val="22"/>`
	return `<w:p><w:pPr><w:spacing w:before="260" w:after="80" w:line="240" w:lineRule="auto"/><w:rPr>` +
		rPr + `</w:rPr></w:pPr><w:r><w:rPr>` + rPr +
		`</w:rPr><w:t xml:space="preserve">` + docxEscape(text) + `</w:t></w:r></w:p>`
}

// insertBeforeParagraphText 把 xml 插到「文字等于 marker 的段落」之前。
func insertBeforeParagraphText(doc, marker, xml string) string {
	token := "<w:t>" + marker + "</w:t>"
	i := strings.Index(doc, token)
	if i < 0 {
		// 有些模板带 xml:space 等属性，退化到宽松匹配。
		if j := strings.Index(doc, ">"+marker+"</w:t>"); j >= 0 {
			i = j + 1
		} else {
			return doc
		}
	}
	para := strings.LastIndex(doc[:i], "<w:p ")
	if p2 := strings.LastIndex(doc[:i], "<w:p>"); p2 > para {
		para = p2
	}
	if para < 0 {
		return doc
	}
	return doc[:para] + xml + doc[para:]
}

// docxTable 渲染一张固定列宽的边框表格。
//
// 参数来源表要求排版确定：同一份数据两次导出必须逐字节一致（D1），所以列宽、
// 边距、字号全部写死，不做自适应。
func docxTable(headers []string, rows [][]string, widths []int) string {
	if len(headers) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>`)
	for _, side := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		fmt.Fprintf(&b, `<w:%s w:val="single" w:sz="4" w:space="0" w:color="D9D9D9"/>`, side)
	}
	b.WriteString(`</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar>` +
		`<w:top w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/>` +
		`<w:bottom w:w="60" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>`)
	for _, w := range widths {
		fmt.Fprintf(&b, `<w:gridCol w:w="%d"/>`, w)
	}
	b.WriteString(`</w:tblGrid><w:tr>`)
	for i, htxt := range headers {
		fmt.Fprintf(&b, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="F2F2F2"/></w:tcPr>%s</w:tc>`,
			widths[i], docxCellParagraph(htxt))
	}
	b.WriteString(`</w:tr>`)
	for _, row := range rows {
		b.WriteString(`<w:tr>`)
		for i, cell := range row {
			width := 0
			if i < len(widths) {
				width = widths[i]
			}
			fmt.Fprintf(&b, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>%s</w:tc>`, width, docxCellParagraph(cell))
		}
		b.WriteString(`</w:tr>`)
	}
	b.WriteString(`</w:tbl>`)
	return b.String()
}

// docxParamSources 渲染参数来源：有来源的进表格，推断参数单独成节标红说明。
//
// 为什么推断要单列：把「无来源（模型推断）」混在表格里，读者会以为它和别的行
// 一样是查证过的。单列一节等于在报告里明确写「这几项没有出处，复核时优先看」。
func docxParamSources(f *db.DBFinding) string {
	if f == nil || f.Reproduction == nil || len(f.Reproduction.ParamSources) == 0 {
		return ""
	}
	var rows [][]string
	var inferred []string
	for _, ps := range f.Reproduction.ParamSources {
		if ps.Inferred {
			reason := strings.TrimSpace(ps.InferredReason)
			if reason == "" {
				reason = "未说明理由"
			}
			inferred = append(inferred, fmt.Sprintf("%s = %s（%s）", ps.Name, orDefault(ps.Value, "空"), reason))
			continue
		}
		where := paramSourceWhere(ps)
		rows = append(rows, []string{ps.Name, orDefault(ps.Value, "（空）"), ps.Source, where})
	}
	var b strings.Builder
	if len(rows) > 0 {
		b.WriteString(docxTable([]string{"参数", "取值", "位置", "来源"}, rows, []int{1500, 1800, 1100, 3900}))
	}
	if len(inferred) > 0 {
		b.WriteString(docxSmallLabel("无来源参数（模型推断，复核时优先核对）"))
		for _, line := range inferred {
			b.WriteString(docxCellParagraph("· " + line))
		}
	}
	return b.String()
}

// docxCodeParagraph renders one packet line as a monospace paragraph inside the
// step card table.
func docxCodeParagraph(line string) string {
	if strings.TrimSpace(line) == "" {
		line = " "
	}
	rPr := fmt.Sprintf(
		`<w:rFonts w:ascii="%s" w:hAnsi="%s" w:eastAsia="宋体" w:cs="%s"/><w:color w:val="262626"/><w:sz w:val="%d"/><w:szCs w:val="%d"/>`,
		stepCodeFont, stepCodeFont, stepCodeFont, stepCodeSize, stepCodeSize)
	return `<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/><w:rPr>` +
		rPr + `</w:rPr></w:pPr><w:r><w:rPr>` + rPr +
		`</w:rPr><w:t xml:space="preserve">` + docxEscape(line) + `</w:t></w:r></w:p>`
}

// docxCodeBlock renders a raw HTTP packet as a borderless shaded table whose
// paragraphs keep the original line breaks and monospace alignment.
func docxCodeBlock(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ""
	}
	truncated := false
	if len(lines) > stepMaxLines {
		lines = lines[:stepMaxLines]
		truncated = true
	}
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>` +
		`<w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="nil"/><w:right w:val="nil"/>` +
		`<w:insideH w:val="nil"/><w:insideV w:val="nil"/></w:tblBorders>` +
		`<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="100" w:type="dxa"/>` +
		`<w:left w:w="140" w:type="dxa"/><w:bottom w:w="100" w:type="dxa"/><w:right w:w="140" w:type="dxa"/>` +
		`</w:tblCellMar></w:tblPr><w:tblGrid><w:gridCol w:w="7800"/></w:tblGrid>` +
		`<w:tr><w:tc><w:tcPr><w:tcW w:w="5000" w:type="pct"/><w:shd w:val="clear" w:color="auto" w:fill="` +
		stepCodeFill + `"/></w:tcPr>`)
	for _, line := range lines {
		b.WriteString(docxCodeParagraph(line))
	}
	if truncated {
		b.WriteString(docxCodeParagraph("…（报文过长，已截断）"))
	}
	b.WriteString(`</w:tc></w:tr></w:tbl>`)
	return b.String()
}

// docxProseParagraph 渲染正文段落（非代码、非表格）：微软雅黑五号，行距 1.25。
func docxProseParagraph(text string) string {
	rPr := `<w:rFonts w:ascii="微软雅黑" w:hAnsi="微软雅黑" w:eastAsia="微软雅黑"/>` +
		`<w:color w:val="262626"/><w:sz w:val="20"/><w:szCs w:val="20"/>`
	var b strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		b.WriteString(`<w:p><w:pPr><w:spacing w:before="40" w:after="40" w:line="300" w:lineRule="auto"/><w:rPr>` +
			rPr + `</w:rPr></w:pPr><w:r><w:rPr>` + rPr +
			`</w:rPr><w:t xml:space="preserve">` + docxEscape(line) + `</w:t></w:r></w:p>`)
	}
	return b.String()
}

// docxSmallLabel renders the grey "请求"/"响应" caption above a code block.
func docxSmallLabel(text string) string {
	rPr := `<w:rFonts w:ascii="微软雅黑" w:hAnsi="微软雅黑" w:eastAsia="微软雅黑"/>` +
		`<w:color w:val="8C8C8C"/><w:sz w:val="16"/><w:szCs w:val="16"/>`
	return `<w:p><w:pPr><w:spacing w:before="140" w:after="40" w:line="240" w:lineRule="auto"/><w:rPr>` +
		rPr + `</w:rPr></w:pPr><w:r><w:rPr>` + rPr +
		`</w:rPr><w:t xml:space="preserve">` + docxEscape(text) + `</w:t></w:r></w:p>`
}

// docxMissingNote renders the grey placeholder shown when a step has no readable
// packet; the report never fills this gap with a prose summary.
func docxMissingNote(text string) string {
	rPr := `<w:rFonts w:ascii="微软雅黑" w:hAnsi="微软雅黑" w:eastAsia="微软雅黑"/>` +
		`<w:i/><w:color w:val="9A9A9A"/><w:sz w:val="16"/><w:szCs w:val="16"/>`
	return `<w:p><w:pPr><w:spacing w:before="0" w:after="80" w:line="240" w:lineRule="auto"/><w:rPr>` +
		rPr + `</w:rPr></w:pPr><w:r><w:rPr>` + rPr +
		`</w:rPr><w:t xml:space="preserve">` + docxEscape(text) + `</w:t></w:r></w:p>`
}

// docxStepCard renders one bordered step card: label + proof, then the request
// and response packets in shaded monospace blocks.
func docxStepCard(n int, c stepCard) string {
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>`)
	for _, side := range []string{"top", "left", "bottom", "right"} {
		fmt.Fprintf(&b, `<w:%s w:val="single" w:sz="4" w:space="0" w:color="%s"/>`, side, stepCardBorder)
	}
	b.WriteString(`<w:insideH w:val="nil"/><w:insideV w:val="nil"/></w:tblBorders>` +
		`<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="140" w:type="dxa"/>` +
		`<w:left w:w="200" w:type="dxa"/><w:bottom w:w="160" w:type="dxa"/><w:right w:w="200" w:type="dxa"/>` +
		`</w:tblCellMar></w:tblPr><w:tblGrid><w:gridCol w:w="8300"/></w:tblGrid>` +
		`<w:tr><w:tc><w:tcPr><w:tcW w:w="5000" w:type="pct"/>`)
	fmt.Fprintf(&b, `<w:tcBorders><w:left w:val="single" w:sz="18" w:space="0" w:color="%s"/></w:tcBorders>`,
		stepCardAccent)
	b.WriteString(`</w:tcPr>`)

	// 标题行：步骤 N + 预期/证明
	b.WriteString(`<w:p><w:pPr><w:spacing w:before="0" w:after="80" w:line="240" w:lineRule="auto"/>` +
		`<w:rPr><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr></w:pPr>`)
	fmt.Fprintf(&b, `<w:r><w:rPr><w:b/><w:color w:val="1A1A1A"/><w:sz w:val="17"/><w:szCs w:val="17"/>`+
		`<w:shd w:val="clear" w:color="auto" w:fill="ECECEC"/></w:rPr><w:t xml:space="preserve">步骤 %d</w:t></w:r>`, n)
	note := ""
	if c.expected != "" {
		note = "预期：" + c.expected
	}
	if c.proves != "" {
		if note != "" {
			note += "　"
		}
		note += "证明：" + c.proves
	}
	if note != "" {
		fmt.Fprintf(&b, `<w:r><w:rPr><w:color w:val="595959"/><w:sz w:val="17"/><w:szCs w:val="17"/>`+
			`</w:rPr><w:t xml:space="preserve">　%s</w:t></w:r>`, docxEscape(note))
	}
	b.WriteString(`</w:p>`)

	if c.request != "" || c.reqMissing {
		b.WriteString(docxSmallLabel("请求"))
		if c.request != "" {
			b.WriteString(docxCodeBlock(c.request))
		} else {
			b.WriteString(docxMissingNote("（该步骤未采集到可读的原始 HTTP 请求报文）"))
		}
	}
	if c.response != "" || c.respMissing {
		b.WriteString(docxSmallLabel("响应"))
		if c.response != "" {
			b.WriteString(docxCodeBlock(c.response))
		} else {
			b.WriteString(docxMissingNote("（该步骤未采集到可读的原始 HTTP 响应报文）"))
		}
	}
	// w:tc 必须以段落收尾
	b.WriteString(`<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="60" w:lineRule="exact"/>` +
		`<w:rPr><w:sz w:val="4"/><w:szCs w:val="4"/></w:rPr></w:pPr></w:p></w:tc></w:tr></w:tbl>`)
	return b.String()
}

// renderStepCards renders every verification step as its own card.
func renderStepCards(f *db.DBFinding) string {
	cards := findingStepCards(f)
	if len(cards) == 0 {
		return ""
	}
	var b strings.Builder
	for i, c := range cards {
		b.WriteString(docxStepCard(i+1, c))
		if i < len(cards)-1 {
			// 卡片之间必须隔一个段落，避免 Word 把相邻表格合并。
			b.WriteString(`<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="140" w:lineRule="exact"/>` +
				`<w:rPr><w:sz w:val="8"/><w:szCs w:val="8"/></w:rPr></w:pPr></w:p>`)
		}
	}
	return b.String()
}

var (
	rePOCNode  = regexp.MustCompile(`<w:t(?: [^>]*)?>POC</w:t>`)
	reTblOpen  = regexp.MustCompile(`<w:tbl(?: [^>]*)?>`)
	reTblClose = regexp.MustCompile(`</w:tbl>`)
)

// replacePOCTable swaps the table that wraps the template's "POC" placeholder
// with the generated step cards. Returns false when the template has no table
// around the placeholder, so the caller can fall back to text replacement.
func replacePOCTable(block, cards string) (string, bool) {
	if cards == "" {
		return block, false
	}
	loc := rePOCNode.FindStringIndex(block)
	if loc == nil {
		return block, false
	}
	opens := reTblOpen.FindAllStringIndex(block[:loc[0]], -1)
	if len(opens) == 0 {
		return block, false
	}
	open := opens[len(opens)-1]
	closes := reTblClose.FindAllStringIndex(block[loc[1]:], -1)
	if len(closes) == 0 {
		return block, false
	}
	closeEnd := loc[1] + closes[0][1]
	return block[:open[0]] + cards + block[closeEnd:], true
}

func findingRemediation(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	g := guidanceFor(f.VulnClass + " " + f.Name)
	text := strings.TrimSpace(g.Remediation)
	if text == "" {
		text = strings.TrimSpace(g.Impact)
	}
	if text == "" {
		text = "请根据漏洞成因及时修复，限制不必要的外暴露面，并在修复后复测确认。"
	}
	return text
}

// vulnNameOnly is used in the summary table: nothing but the vulnerability
// name is allowed there (no severity, class, finding id or task text).
func vulnNameOnly(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	n := strings.TrimSpace(f.Name)
	if n == "" {
		return "未命名漏洞"
	}
	return stripProcessNotes(n)
}

func normalizeReportURL(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "`\"'<>")
	s = strings.TrimRight(s, ".,;:!?)⟩）】")
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	return u.String()
}

func requestHost(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "Host") {
			continue
		}
		if h := strings.TrimSpace(value); h != "" {
			return h
		}
	}
	return ""
}

func requestTarget(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) >= 2 && (strings.HasPrefix(parts[0], "GET") || strings.HasPrefix(parts[0], "POST") ||
			strings.HasPrefix(parts[0], "PUT") || strings.HasPrefix(parts[0], "PATCH") ||
			strings.HasPrefix(parts[0], "DELETE") || strings.HasPrefix(parts[0], "HEAD") ||
			strings.HasPrefix(parts[0], "OPTIONS")) {
			return parts[1]
		}
	}
	return ""
}

func urlFromRequest(raw, hostHint string) string {
	target := requestTarget(raw)
	if target == "" {
		return ""
	}
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return normalizeReportURL(target)
	}
	if !strings.HasPrefix(target, "/") {
		return ""
	}
	host := requestHost(raw)
	if host == "" {
		host = hostHint
	}
	if host == "" {
		return ""
	}
	scheme := "http"
	if u, err := url.Parse("//" + host); err == nil {
		switch u.Port() {
		case "443", "8443", "9443":
			scheme = "https"
		}
	}
	return normalizeReportURL(scheme + "://" + host + target)
}

// preferHTTPSURLs removes http/https duplicates of the same interface, keeping
// the https form recorded in the evidence. Order is preserved.
func preferHTTPSURLs(urls []string) []string {
	type endpoint struct {
		host string
		uri  string
	}
	order := []endpoint{}
	best := map[endpoint]string{}
	httpsHosts := map[string]bool{}
	for _, raw := range urls {
		if u, err := url.Parse(raw); err == nil && u.Scheme == "https" {
			httpsHosts[strings.ToLower(u.Host)] = true
		}
	}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		// 同一主机一旦有 https 证据，就不再输出该主机推出来的 http 变体。
		if u.Scheme == "http" && httpsHosts[strings.ToLower(u.Host)] {
			u.Scheme = "https"
			raw = u.String()
		}
		key := endpoint{strings.ToLower(u.Host), u.RequestURI()}
		if _, seen := best[key]; !seen {
			order = append(order, key)
		}
		if u.Scheme == "https" || best[key] == "" {
			best[key] = raw
		}
	}
	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, best[key])
	}
	return out
}

// findingURLs returns the concrete URL interface links for a finding. Primary
// sources are the recorded traffic snapshot / parameter provenance / request
// line; secondary sources (URLs embedded in evidence text) are used only when
// no primary URL can be recovered.
func findingURLs(f *db.DBFinding) []string {
	if f == nil {
		return nil
	}
	seen := map[string]bool{}
	var primary, secondary []string
	add := func(list *[]string, raw string) {
		u := normalizeReportURL(raw)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		*list = append(*list, u)
	}

	if f.Reproduction != nil {
		for _, ps := range f.Reproduction.ParamSources {
			add(&primary, ps.URL)
		}
	}
	for _, b := range f.TrafficBindings {
		add(&primary, b.Snapshot.URL)
	}
	for _, p := range f.EvidencePackets {
		add(&primary, p.Snapshot.URL)
	}

	hostHint := requestHost(f.HTTPRequest)
	add(&primary, urlFromRequest(f.HTTPRequest, hostHint))
	if f.Reproduction != nil {
		for _, step := range f.Reproduction.Steps {
			add(&primary, urlFromRequest(step.Request, hostHint))
			for _, m := range reURLInText.FindAllString(step.Request, -1) {
				add(&primary, m)
			}
			for _, m := range reURLInText.FindAllString(step.Response, -1) {
				add(&secondary, m)
			}
		}
		add(&secondary, urlFromRequest(f.Reproduction.EntryPoint, hostHint))
		for _, m := range reURLInText.FindAllString(f.Reproduction.EntryPoint, -1) {
			add(&secondary, m)
		}
	}
	for _, line := range strings.Split(f.Evidence, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "匹配地址:") {
			add(&primary, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "匹配地址:")))
		}
	}
	for _, m := range reURLInText.FindAllString(f.Evidence, -1) {
		add(&secondary, m)
	}
	if len(primary) > 0 {
		return preferHTTPSURLs(primary)
	}
	if len(secondary) > 0 {
		return preferHTTPSURLs(secondary)
	}
	if h := findingTargetFromDB(f); h != "" {
		add(&primary, h)
	}
	return preferHTTPSURLs(primary)
}

// requiredTemplatePlaceholders is the fixed layout contract. The renderer needs
// every one of these anchors to fill the mandated structure; a template missing
// any of them cannot produce the standard report, so uploads are rejected and
// exports fall back to the built-in template.
var requiredTemplatePlaceholders = []struct{ token, label string }{
	{"XXXX年XX月XX日", "封面日期占位 XXXX年XX月XX日"},
	{"XX漏洞", "涉及漏洞占位 XX漏洞"},
	{"XXX", "系统URL占位 XXX"},
	{"2.1 XX漏洞", "漏洞详情标题 2.1 XX漏洞"},
	{"2.2 XX漏洞", "漏洞详情结束标题 2.2 XX漏洞"},
	{"2.1.1 漏洞描述", "小节标题 2.1.1 漏洞描述"},
	{"2.1.2 漏洞验证", "小节标题 2.1.2 漏洞验证"},
	{"2.1.3 修复建议", "小节标题 2.1.3 修复建议"},
	{"POC", "验证步骤占位 POC"},
}

// MissingTemplatePlaceholders reports the mandatory anchors a DOCX template
// lacks. Empty means the template can carry the full mandated structure.
func MissingTemplatePlaceholders(template []byte) []string {
	zr, err := zip.NewReader(bytes.NewReader(template), int64(len(template)))
	if err != nil {
		return []string{"不是有效的 DOCX 文件"}
	}
	var doc string
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		b, err := readZipFile(f)
		if err != nil {
			return []string{"无法读取 word/document.xml"}
		}
		doc = string(b)
		break
	}
	if doc == "" {
		return []string{"缺少 word/document.xml"}
	}
	var missing []string
	for _, p := range requiredTemplatePlaceholders {
		if !strings.Contains(doc, ">"+p.token+"</w:t>") {
			missing = append(missing, p.label)
		}
	}
	return missing
}

// ReportLocation is the timezone used for the report cover date and the
// exported file name. Chinese deployments expect Beijing time; when the
// container ships without tzdata we fall back to a fixed +08:00 zone instead of
// silently using UTC (which would shift the date for 8 hours every night).
func ReportLocation() *time.Location {
	if loc, err := time.LoadLocation("Asia/Shanghai"); err == nil {
		return loc
	}
	return time.FixedZone("CST", 8*60*60)
}

// Now returns the current time in the report timezone.
func Now() time.Time { return time.Now().In(ReportLocation()) }

// RenderTemplateDOCX renders the report and guarantees the mandated structure:
// if the given template leaves any anchor unfilled (e.g. an unexpected layout
// uploaded before validation existed), it is re-rendered with the built-in
// template instead of shipping a half-empty report.
func RenderTemplateDOCX(template []byte, in TemplateDOCXInput) ([]byte, error) {
	// 死约束第一道：模板缺少任一结构锚点，直接改用内置模板。
	if missing := MissingTemplatePlaceholders(template); len(missing) > 0 && !bytes.Equal(template, DefaultTemplateDOCX) {
		log.Printf("[report] 模板缺少强制结构锚点，改用内置模板: %v", missing)
		template = DefaultTemplateDOCX
	}
	out, err := renderTemplateDOCXOnce(template, in)
	if err != nil {
		return nil, err
	}
	// 死约束第二道：渲染后仍残留锚点，说明模板布局不匹配，重出一次。
	if hasPlaceholderResidue(out) && !bytes.Equal(template, DefaultTemplateDOCX) {
		log.Printf("[report] 模板渲染后仍残留结构占位，改用内置模板重出")
		return renderTemplateDOCXOnce(DefaultTemplateDOCX, in)
	}
	return out, nil
}

var residueTokens = []string{"XX漏洞", "2.1 XX漏洞", "POC"}

// hasPlaceholderResidue reports whether any mandatory anchor survived rendering,
// which means the template did not match the mandated layout.
func hasPlaceholderResidue(docx []byte) bool {
	zr, err := zip.NewReader(bytes.NewReader(docx), int64(len(docx)))
	if err != nil {
		return false
	}
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		b, err := readZipFile(f)
		if err != nil {
			return false
		}
		doc := string(b)
		for _, tok := range residueTokens {
			if strings.Contains(doc, ">"+tok+"</w:t>") {
				return true
			}
		}
		return false
	}
	return false
}

// renderTemplateDOCXOnce fills the built-in DOCX template with findings using the
// template's own layout: cover, summary table and per-vulnerability detail
// sections. All unrelated parts (header, styles, numbering, sectPr) are kept
// byte-for-byte from the template.
func renderTemplateDOCXOnce(template []byte, in TemplateDOCXInput) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(template), int64(len(template)))
	if err != nil {
		return nil, fmt.Errorf("打开模板失败: %w", err)
	}
	var document []byte
	found := false
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			document, err = readZipFile(f)
			if err != nil {
				return nil, err
			}
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("模板缺少 word/document.xml")
	}
	doc := string(document)

	// 1) Cover date.
	at := in.GeneratedAt
	if at.IsZero() {
		at = Now()
	}
	doc = replaceTextExact(doc, "XXXX年XX月XX日", fmt.Sprintf("%d年%02d月%02d日", at.Year(), int(at.Month()), at.Day()))

	// 2) Summary table: 涉及漏洞 = name only; 系统URL = concrete URL links;
	//    威胁等级 = counts. HostLines are intentionally ignored.
	all := append([]*db.DBFinding(nil), in.Findings...)
	sortFindingsForExport(all)
	// C4：正文只收通过准入校验的漏洞；其余进附录并写明缺什么。
	// legacy（存量、未判定）同样进附录——「没判过」不等于「验证过」。
	items := make([]*db.DBFinding, 0, len(all))
	var appendix []*db.DBFinding
	for _, f := range all {
		if f.EvidenceVerdict == "verified" {
			items = append(items, f)
			continue
		}
		appendix = append(appendix, f)
	}
	sevCounts := map[string]int{}
	for _, f := range items {
		sevCounts[strings.ToLower(strings.TrimSpace(f.Severity))]++
	}
	var vulnLines, sevLines []string
	urlSeen := map[string]bool{}
	var urlLines []string
	for _, f := range items {
		vulnLines = append(vulnLines, vulnNameOnly(f))
		for _, u := range findingURLs(f) {
			if !urlSeen[u] {
				urlSeen[u] = true
				urlLines = append(urlLines, u)
			}
		}
	}
	for _, s := range []struct{ key, label string }{
		{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
	} {
		if n := sevCounts[s.key]; n > 0 {
			sevLines = append(sevLines, fmt.Sprintf("%s：%d", s.label, n))
		}
	}
	if len(sevLines) == 0 {
		sevLines = append(sevLines, "暂无严重度信息")
	}

	doc = replacePlaceholderParagraphs(doc, "XX漏洞", vulnLines)
	doc = replacePlaceholderParagraphs(doc, "XXX", urlLines)
	doc = replacePlaceholderGroup(doc, []string{"高危", "中危", "低危"}, sevLines)

	// 3) Detail section: cut everything from the first "2.1 XX漏洞" paragraph up
	//    to (but excluding) the "2.2 XX漏洞" paragraph, then rebuild per finding.
	detailStart := strings.Index(doc, "<w:t>2.1 XX漏洞</w:t>")
	detailEnd := strings.Index(doc, "<w:t>2.2 XX漏洞</w:t>")
	if detailStart >= 0 && detailEnd > detailStart {
		paraStart := strings.LastIndex(doc[:detailStart], "<w:p ")
		if paraStart < 0 {
			paraStart = strings.LastIndex(doc[:detailStart], "<w:p>")
		}
		paraEnd := strings.LastIndex(doc[:detailEnd], "<w:p ")
		if paraEnd < 0 {
			paraEnd = strings.LastIndex(doc[:detailEnd], "<w:p>")
		}
		block := doc[paraStart:paraEnd]
		var rebuilt strings.Builder
		for i, f := range items {
			sec := block
			n := i + 1
			title := vulnNameOnly(f)
			sec = replaceTextExact(sec, "2.1 XX漏洞",
				fmt.Sprintf("2.%d %s（%s）", n, title, templateSeverityLabel(f.Severity)))
			sec = replaceTextExact(sec, "2.1.1 漏洞描述", fmt.Sprintf("2.%d.1 漏洞描述", n))
			sec = replaceTextExact(sec, "2.1.2 漏洞验证", fmt.Sprintf("2.%d.2 漏洞验证", n))
			sec = replaceTextExact(sec, "2.1.3 修复建议", fmt.Sprintf("2.%d.3 修复建议", n))
			sec = setParagraphAfterHeading(sec, fmt.Sprintf("2.%d.1 漏洞描述", n), findingDesc(f))
			if cards := renderStepCards(f); cards != "" {
				if next, ok := replacePOCTable(sec, cards); ok {
					sec = next
				} else {
					// 模板没给步骤预留表格：退化为纯文本，至少不丢内容。
					sec = replaceTextExact(sec, "POC", truncateForTemplate(findingSteps(f), 30000))
				}
			} else {
				sec = replaceTextExact(sec, "POC", "（暂无复现步骤）")
			}
			// 参数来源表：每个 POC 参数的出处，推断项单列成节。放在修复建议之前，
			// 与「验证 → 来源 → 修复」的阅读顺序一致。
			if psTable := docxParamSources(f); psTable != "" {
				sec = insertParaBeforeHeading(sec, fmt.Sprintf("2.%d.3 修复建议", n),
					docxSmallLabel("参数来源（POC 中每个参数的取值出处，操作员逐项核对）")+psTable)
			}
			// 证据摘录：发现详情页「证据」全文（含核验判定逻辑与中间证据）此前
			// 在模板报告里整段缺失——步骤卡片只有报文，判定「为什么算/不算漏洞」
			// 的过程跟着丢了。插在修复建议之前，与发现详情页的阅读顺序一致。
			if ev := strings.TrimSpace(sanitizeEvidence(f.Evidence)); ev != "" {
				sec = insertParaBeforeHeading(sec, fmt.Sprintf("2.%d.3 修复建议", n),
					docxSmallLabel("证据摘录（完整核验过程，逐条请求响应的判定依据）")+
						docxCodeBlock(truncateForTemplate(ev, 20000)))
			}
			// 分析补充（D2）：入库时固化的一段文字，导出只读、不重新生成。
			// 为什么不能现生成：同一份报告两次导出必须字节一致，而「影响描述」
			// 属于交付结论，同一漏洞每导一次换一个说法，客户会当成两份结论。
			if an := db.SanitizeAnalysis(f.Analysis); an != "" {
				sec = insertParaBeforeHeading(sec, fmt.Sprintf("2.%d.3 修复建议", n),
					docxSmallLabel("分析补充（入库时固化，导出不再生成）")+docxProseParagraph(an))
			}
			sec = setParagraphAfterHeading(sec, fmt.Sprintf("2.%d.3 修复建议", n), findingRemediation(f))
			rebuilt.WriteString(sec)
		}
		if len(items) == 0 {
			rebuilt.WriteString(replaceTextExact(block, "2.1 XX漏洞", "2.1 暂无漏洞"))
		}
		doc = doc[:paraStart] + rebuilt.String() + doc[paraEnd:]
	}
	// C4 附录段：未通过准入校验的发现单列，写明结论与缺口。
	// 为什么不塞进正文：正文是要客户照着复现的，混进「未验证」就等于让报告
	// 自己承认有不可复现的结论——那比少写一条更伤。
	if xml := docxAppendix(appendix); xml != "" {
		doc = insertBeforeParagraphText(doc, "2.2 XX漏洞", xml)
	}
	// Drop the trailing "2.2 XX漏洞" placeholder paragraph.
	doc = removeParagraphsWithText(doc, "2.2 XX漏洞")
	// 截图功能暂不使用：无论模板是否自带该段落，导出时一律移除。
	doc = removeParagraphsWithText(doc, "截图")

	// 4) Repack, preserving every other part of the template byte-for-byte.
	return repackDOCX(zr, map[string][]byte{"word/document.xml": []byte(doc)})
}

// repackDOCX 重打包 DOCX，替换 map 里点名的条目，其余条目按模板原始 header
// 原样写回。
//
// 为什么不用 zw.Create(name)：那会给每个条目盖上 time.Now()，同一份报告导出
// 两次字节就不同，sha256 也不同。报告是交付物，必须「同一输入同一字节」——
// 否则无法用 hash 证明两份报告内容一致，也无法按 hash 去重留档。
func repackDOCX(zr *zip.Reader, replace map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		hdr := f.FileHeader // 值拷贝：时间戳、压缩方式、外部属性全部沿用模板
		w, err := zw.CreateHeader(&hdr)
		if err != nil {
			return nil, err
		}
		data, ok := replace[f.Name]
		if !ok {
			data, err = readZipFile(f)
			if err != nil {
				return nil, err
			}
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(rc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// findingTargetFromDB builds a short host/port label from a finding's evidence.
func findingTargetFromDB(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	return findingTarget(dbFindingToInput(f))
}

func dbFindingToInput(f *db.DBFinding) FindingReportInput {
	return FindingReportInput{
		FindingID: f.ID, Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity,
		Summary: f.Summary, Evidence: f.Evidence, HTTPRequest: f.HTTPRequest,
		HTTPResponse: f.HTTPResponse, Confidence: f.Confidence,
	}
}

// fillPlaceholderParagraphs replaces the first paragraph whose text is exactly
// one of placeholders with `lines` (one paragraph each), and removes all other
// paragraphs whose text is one of placeholders.
func fillPlaceholderParagraphs(doc string, placeholders []string, lines []string) string {
	if len(lines) == 0 {
		lines = []string{"—"}
	}
	isPlaceholder := func(t string) bool {
		t = strings.TrimSpace(t)
		for _, ph := range placeholders {
			if t == ph {
				return true
			}
		}
		return false
	}
	paras := reParaBlock.FindAllString(doc, -1)
	var template string
	var templatePos = -1
	for i, p := range paras {
		if isPlaceholder(textOf(p)) {
			template = p
			templatePos = i
			break
		}
	}
	if templatePos < 0 {
		return doc
	}
	var built strings.Builder
	for _, line := range lines {
		loc := reWText.FindStringIndex(template)
		if loc == nil {
			built.WriteString(template)
			continue
		}
		block := template[:loc[0]] + `<w:t xml:space="preserve">` + docxEscape(line) + `</w:t>` + template[loc[1]:]
		built.WriteString(block)
	}
	doc = strings.Replace(doc, template, built.String(), 1)
	for _, p := range paras {
		if p == template || !isPlaceholder(textOf(p)) {
			continue
		}
		doc = strings.Replace(doc, p, "", 1)
	}
	return doc
}

func replacePlaceholderParagraphs(doc, placeholder string, lines []string) string {
	return fillPlaceholderParagraphs(doc, []string{placeholder}, lines)
}

func replacePlaceholderGroup(doc string, placeholders, lines []string) string {
	return fillPlaceholderParagraphs(doc, placeholders, lines)
}

func removeParagraphsWithText(doc, txt string) string {
	paras := reParaBlock.FindAllString(doc, -1)
	for _, p := range paras {
		if strings.TrimSpace(textOf(p)) == txt {
			doc = strings.Replace(doc, p, "", 1)
		}
	}
	return doc
}

// setParagraphAfterHeading fills the first empty paragraph following a heading
// whose text equals marker, with newText.
// insertParaBeforeHeading inserts raw paragraphs immediately before the
// heading paragraph whose visible text equals marker. Heading not found →
// block unchanged (the caller decides whether that is acceptable).
func insertParaBeforeHeading(block, marker, paragraphs string) string {
	paras := reParaBlock.FindAllStringIndex(block, -1)
	for _, rng := range paras {
		p := block[rng[0]:rng[1]]
		if strings.TrimSpace(textOf(p)) != marker {
			continue
		}
		return block[:rng[0]] + paragraphs + block[rng[0]:]
	}
	return block
}

func setParagraphAfterHeading(block, marker, newText string) string {
	paras := reParaBlock.FindAllStringIndex(block, -1)
	for i, rng := range paras {
		p := block[rng[0]:rng[1]]
		if strings.TrimSpace(textOf(p)) != marker {
			continue
		}
		for j := i + 1; j < len(paras); j++ {
			np := block[paras[j][0]:paras[j][1]]
			if strings.TrimSpace(textOf(np)) != "" {
				continue
			}
			loc := reWText.FindStringIndex(np)
			var filled string
			if loc == nil {
				idx := strings.LastIndex(np, "</w:p>")
				if idx < 0 {
					break
				}
				filled = np[:idx] + "<w:r><w:t xml:space=\"preserve\">" + docxEscape(newText) + "</w:t></w:r>" + np[idx:]
			} else {
				filled = np[:loc[0]] + "<w:t xml:space=\"preserve\">" + docxEscape(newText) + "</w:t>" + np[loc[1]:]
			}
			block = strings.Replace(block, np, filled, 1)
			return block
		}
		return block
	}
	return block
}

// orDefault 返回 s，空串时用默认值（表格里不能留空白单元格）。
func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
