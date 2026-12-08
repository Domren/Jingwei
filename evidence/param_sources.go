package evidence

import (
	"context"
	"strings"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/paramsrc"
)

// 参数来源三路（B6）的落地：机械解析 → 流量反推 → 模型补充。
//
// 顺序不能反。模型填 sources 时经常整条 inferred，或在 detail 里写一句「来自列表
// 接口」——这对复核没有帮助。平台先把报文里长着的参数算出来（最硬），再用本任务
// 抓到的响应/JS 反推剩下的名字（次硬），最后才接受模型的 inferred（必须带理由）。
//
// 不覆盖模型明确给出的来源：模型可能知道「值是从上一个响应里读的」，而平台只看到
// 报文本身。平台的结论只填补空缺、替换 inferred。

// taskDocs 收集本任务窗口里可用于反推来源的文档（JS / JSON / HTML 响应）。
//
// 只看响应体，不看请求：参数来源是「值从哪读来」而不是「发到哪去」。文档数量与
// 单份大小都设上限——反推是尽力而为，不能为了它把整个任务窗口读进内存。
func (s *Store) taskDocs(taskID int64) []paramsrc.Doc {
	if s == nil || s.Buf == nil || taskID <= 0 {
		return nil
	}
	entries, err := s.Buf.List(taskID, 0)
	if err != nil {
		return nil
	}
	const maxDocs, maxDocBytes = 60, 512 << 10
	var docs []paramsrc.Doc
	for i := len(entries) - 1; i >= 0 && len(docs) < maxDocs; i-- {
		e := entries[i]
		if !e.HasResponse {
			continue
		}
		ct := e.ContentType
		low := strings.ToLower(ct)
		if !strings.Contains(low, "javascript") && !strings.Contains(low, "json") &&
			!strings.Contains(low, "html") && !strings.HasSuffix(strings.ToLower(e.Path), ".js") {
			continue
		}
		packet, err := s.Buf.ReadPacket(e, "response")
		if err != nil || len(packet) == 0 || len(packet) > maxDocBytes {
			continue
		}
		_, body := splitRawPacket(string(packet))
		docs = append(docs, paramsrc.Doc{URL: e.URL, ContentType: ct, Body: body})
	}
	return docs
}

// enrichParamSources 就地补全 repro.ParamSources。
func (s *Store) enrichParamSources(ctx context.Context, taskID int64, repro *db.Reproduction) {
	if repro == nil {
		return
	}
	var extracted []paramsrc.ParamSource
	for _, st := range repro.Steps {
		extracted = append(extracted, paramsrc.ExtractFromPacket(st.Request, packetURL(st.Request))...)
	}
	if repro.Poc.URL != "" && repro.Poc.Body != "" {
		packet := repro.Poc.Method + " " + repro.Poc.URL + " HTTP/1.1\r\nHost: " + hostOf(repro.Poc.URL)
		for k, v := range repro.Poc.Headers {
			packet += "\r\n" + k + ": " + v
		}
		packet += "\r\n\r\n" + repro.Poc.Body
		extracted = append(extracted, paramsrc.ExtractFromPacket(packet, repro.Poc.URL)...)
	}
	if len(extracted) == 0 && len(repro.ParamSources) == 0 {
		return
	}
	docs := s.taskDocs(taskID)
	repro.ParamSources = mergeParamSources(repro.ParamSources, extracted, docs)
}

// mergeParamSources 合并三路来源。existing 是模型填的，extracted 是平台解析的。
func mergeParamSources(existing []db.ParamSource, extracted []paramsrc.ParamSource, docs []paramsrc.Doc) []db.ParamSource {
	byName := make(map[string]db.ParamSource, len(existing))
	order := make([]string, 0, len(existing))
	for _, p := range existing {
		if _, ok := byName[p.Name]; !ok {
			order = append(order, p.Name)
		}
		byName[p.Name] = p
	}
	for _, e := range extracted {
		cur, ok := byName[e.Name]
		if !ok {
			byName[e.Name] = toDBParam(e)
			order = append(order, e.Name)
			continue
		}
		// 模型标了 inferred（无来源）而报文里明明有：以报文为准，并清掉推断标记——
		// 留着它会让报告把「其实有来源」的参数标红。
		if cur.Inferred {
			byName[e.Name] = toDBParam(e)
			continue
		}
		// 模型给了位置但没给 URL：补上来源 URL，别丢模型给的 detail。
		if cur.URL == "" && e.URL != "" {
			cur.URL = e.URL
		}
		if cur.Detail == "" {
			cur.Detail = e.Detail
		}
		byName[e.Name] = cur
	}
	// 反推：仍无来源的参数，看名字是否出现在本任务的 JS/JSON/HTML 响应里。
	for name, cur := range byName {
		if cur.URL != "" && !cur.Inferred && cur.JSFile != "" {
			continue
		}
		if cur.Source == "js" && cur.JSFile != "" {
			continue
		}
		ps, ok := paramsrc.DeriveFromDocs(name, docs)
		if !ok {
			continue
		}
		merged := toDBParam(ps)
		merged.Value = cur.Value
		// 模型明确说是 form/json 的，保留模型的位置判断，只借文档的 URL/片段。
		if !cur.Inferred && cur.Source != "" {
			merged.Source = cur.Source
			merged.Detail = cur.Detail
		}
		byName[name] = merged
	}
	out := make([]db.ParamSource, 0, len(byName))
	for _, n := range order {
		if p, ok := byName[n]; ok {
			out = append(out, p)
		}
	}
	return out
}

func toDBParam(p paramsrc.ParamSource) db.ParamSource {
	return db.ParamSource{
		Name: p.Name, Value: p.Value, Source: p.Source, URL: p.URL, Detail: p.Detail,
		Inferred: p.Inferred, InferredReason: "", JSFile: p.JSFile, Snippet: p.Snippet,
		Extracted: p.Extracted,
	}
}

// packetURL 从请求报文里拼出完整 URL（Host 头 + 请求行目标）。
func packetURL(packet string) string {
	lines := strings.Split(strings.ReplaceAll(packet, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return ""
	}
	target := fields[1]
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target
	}
	host := ""
	for _, line := range lines[1:] {
		if i := strings.IndexByte(line, ':'); i > 0 && strings.EqualFold(strings.TrimSpace(line[:i]), "host") {
			host = strings.TrimSpace(line[i+1:])
			break
		}
	}
	if host == "" {
		return ""
	}
	return "http://" + host + target
}

func hostOf(rawURL string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return s
}
