package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// 2026-12-31 补充口径（运行日志出现 SQL 语句/表名）：
//
//	运行日志里出现 SQL 语句、表名时：
//	  1) 先「标注」出来（SQL 片段 + 表名）；
//	  2) 顺着线索主动测 SQL 注入：日志端点自身参数、日志中出现的同源带参 URL；
//	  3) 测出注入 → 报 SQL 注入漏洞（high）；
//	  4) 测不出注入 → 只作为「敏感信息」标注（low），
//	     不算账号口令/公民信息泄露，不算漏洞。
//
// 注入探测只用只读语义（单引号/引号报错、SLEEP/pg_sleep/WAITFOR 时间盲注），
// 不发任何写语句；候选路径过滤删除/篡改/登录/上传/支付等高危动作。

const (
	// LogicSQLInjection 由运行日志 SQL 语句/表名线索串联确认的 SQL 注入。
	LogicSQLInjection = "sql_injection"
	// LogicSQLExposureNote 运行日志暴露 SQL 语句/表名（未确认注入，仅敏感信息标注）。
	LogicSQLExposureNote = "sql_statement_exposure"
)

var (
	// SQL 语句片段：SELECT ... FROM tbl / INSERT INTO tbl / UPDATE tbl SET / DELETE FROM tbl。
	reSQLStmt = regexp.MustCompile(`(?i)\b(?:SELECT\s+[^\r\n;]{1,220}?\s+FROM\s+[` + "`" + `"\[\]\w.]+|INSERT\s+INTO\s+[` + "`" + `"\[\]\w.]+|UPDATE\s+[` + "`" + `"\[\]\w.]+\s+SET\b|DELETE\s+FROM\s+[` + "`" + `"\[\]\w.]+)`)
	// 从 SQL 或错误文本里提取表名。
	reSQLTableName = regexp.MustCompile(`(?i)\b(?:FROM|JOIN|INTO|UPDATE)\s+[` + "`" + `"\[\]]*([A-Za-z_][A-Za-z0-9_]{1,48})`)
	// 表名上下文：Table 'db.xxx' doesn't exist / for table 'xxx'。
	reSQLTableCtx = regexp.MustCompile(`(?i)\b(?:table|table_name)\s+['"` + "`" + `\[]?(?:[A-Za-z0-9_]+\.)?[` + "`" + `"']?([A-Za-z_][A-Za-z0-9_]{2,48})`)
	// 数据库报错特征（与基线比对，新增才算）。
	reSQLiErrSig = regexp.MustCompile(`(?i)(you have an error in your sql syntax|warning:\s*(?:mysql|mysqli|pg)_|mysql_fetch_|mysql_num_rows|unclosed quotation mark|quoted string not properly terminated|ora-[0-9]{5}|sqlstate\[[0-9a-z]+\]|syntax error at or near|sqlite3?[_.]|pg_query\(\)|improperly formed|operand should contain 1 column|invalid input syntax for type|unknown column|unknown table)`)
	// 日志文本中出现的同源带参 URL（相对路径或绝对 URL）。
	reLogLink = regexp.MustCompile(`(?i)(?:https?://[^\s"'<>()\[\]{}]+|/[A-Za-z0-9_\-./]{2,120}\?[^\s"'<>()\[\]{}]+)`)
	// 注入探测候选路径过滤：删除/篡改/登录/上传/支付等动作一个包都不发。
	reSQLiUnsafePath = regexp.MustCompile(`(?i)(delete|remove|drop|destroy|clear|wipe|flush|purge|truncate|reset|update|edit|modify|save|insert|add|create|upload|import|pay|refund|withdraw|exec|cmd|shell|shutdown|reboot|lock|unlock|logout|login|register|signout)`)
)

var sqlTableNoise = map[string]bool{
	"dual": true, "select": true, "information_schema": true, "mysql": true, "sys": true,
	"pg_catalog": true, "table": true, "where": true, "set": true, "values": true, "as": true,
	"the": true, "this": true, "not": true, "null": true, "from": true,
}

// SQLExposureEvidence 从日志正文中提取 SQL 语句片段与表名。
// 只在 ProbeRuntimeLog 的 strongLog 响应上调用，不会在普通页面误触发。
func SQLExposureEvidence(body string) (tables []string, queries []string, ok bool) {
	if body == "" {
		return nil, nil, false
	}
	ms := reSQLStmt.FindAllString(body, 6)
	if len(ms) == 0 {
		return nil, nil, false
	}
	seenQ := map[string]bool{}
	for _, s := range ms {
		q := strings.Join(strings.Fields(s), " ")
		if len(q) > 180 {
			q = q[:180] + "..."
		}
		if !seenQ[q] {
			seenQ[q] = true
			queries = append(queries, q)
		}
		if len(queries) >= 4 {
			break
		}
	}
	seenT := map[string]bool{}
	addTable := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" || len(t) < 2 || len(t) > 48 {
			return
		}
		low := strings.ToLower(t)
		if sqlTableNoise[low] || seenT[low] || len(tables) >= 6 {
			return
		}
		seenT[low] = true
		tables = append(tables, t)
	}
	for _, m := range reSQLTableName.FindAllStringSubmatch(strings.Join(ms, "\n"), -1) {
		addTable(m[1])
	}
	// 报错文本里常见 Table 'db.t_order' doesn't exist，再补一轮表名。
	for _, m := range reSQLTableCtx.FindAllStringSubmatch(body, -1) {
		addTable(m[1])
	}
	sort.Slice(tables, func(i, j int) bool { return strings.ToLower(tables[i]) < strings.ToLower(tables[j]) })
	return tables, queries, true
}

// sqliCandidate 一个候选注入点。
type sqliCandidate struct {
	Method string
	URL    string // 原始 URL（不含注入 payload）
	Kind   string // query | json
	Field  string
	Orig   string
	Body   string // 原 JSON body（Kind=json）
}

// sqlInjectionCandidates 生成候选注入点：当前参数、JSON 字段、日志中同源带参 URL。
func sqlInjectionCandidates(method, rawURL, body, logText, origin string) []sqliCandidate {
	if origin == "" {
		origin = probeOriginOf(rawURL)
	}
	originHost := ""
	if o, err := url.Parse(origin); err == nil {
		originHost = o.Host
	}
	out := []sqliCandidate{}
	seen := map[string]bool{}
	add := func(c sqliCandidate) {
		if len(out) >= 5 || c.Field == "" || c.URL == "" || c.Orig == "" {
			return
		}
		u, err := url.Parse(c.URL)
		if err != nil || u.Host == "" || originHost == "" || !strings.EqualFold(u.Host, originHost) {
			return
		}
		if !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "..") {
			return
		}
		// 只测读取类路径：删除/篡改/登录/上传/支付等动作一个包都不发。
		if reSQLiUnsafePath.MatchString(u.Path) {
			return
		}
		key := strings.ToLower(c.Method) + "|" + c.Kind + "|" + c.Field + "|" + c.URL
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, c)
	}
	cleanVal := func(v string) (string, bool) {
		v = strings.TrimSpace(v)
		if v == "" || len(v) > 40 || strings.ContainsAny(v, "'\" \t\r\n") {
			return "", false
		}
		return v, true
	}

	// 1) 当前日志请求自身的 query 参数。
	if u, err := url.Parse(rawURL); err == nil && u.RawQuery != "" {
		qs := u.Query()
		names := make([]string, 0, len(qs))
		for k := range qs {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			if vals := qs[k]; len(vals) > 0 {
				if orig, ok := cleanVal(vals[0]); ok {
					add(sqliCandidate{Method: method, URL: rawURL, Kind: "query", Field: k, Orig: orig})
				}
			}
			if len(out) >= 2 {
				break
			}
		}
	}
	// 2) 当前日志请求的 JSON body 字段。
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(body), &obj) == nil {
			names := make([]string, 0, len(obj))
			for k := range obj {
				names = append(names, k)
			}
			sort.Strings(names)
			added := 0
			for _, k := range names {
				if added >= 2 || len(out) >= 4 {
					break
				}
				var orig string
				switch v := obj[k].(type) {
				case string:
					orig = v
				case float64:
					orig = fmt.Sprintf("%.0f", v)
				default:
					continue
				}
				if orig, ok := cleanVal(orig); ok {
					add(sqliCandidate{Method: method, URL: rawURL, Kind: "json", Field: k, Orig: orig, Body: body})
					added++
				}
			}
		}
	}
	// 3) 日志文本里出现的同源带参 URL（线索）。
	if logText != "" && len(out) < 5 {
		for _, l := range reLogLink.FindAllString(logText, 8) {
			l = strings.TrimRight(l, ".,;:)]}")
			full := l
			if !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
				full = origin + l
			}
			u, err := url.Parse(full)
			if err != nil || u.RawQuery == "" {
				continue
			}
			qs := u.Query()
			names := make([]string, 0, len(qs))
			for k := range qs {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				if vals := qs[k]; len(vals) > 0 {
					if orig, ok := cleanVal(vals[0]); ok {
						add(sqliCandidate{Method: "GET", URL: full, Kind: "query", Field: k, Orig: orig})
						break
					}
				}
			}
			if len(out) >= 5 {
				break
			}
		}
	}
	return out
}

func setSQLiQueryValue(rawURL, field, val string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(field, val)
	u.RawQuery = q.Encode()
	return u.String()
}

func buildSQLiReq(c sqliCandidate, payload string, opts LogicOptions) DeepRequest {
	if c.Kind == "json" {
		obj := map[string]any{}
		_ = json.Unmarshal([]byte(c.Body), &obj)
		obj[c.Field] = payload
		b, _ := json.Marshal(obj)
		return DeepRequest{Method: c.Method, URL: c.URL, Body: string(b), BodyType: "json",
			Headers: map[string]string{"Content-Type": "application/json"}, Timeout: opts.Timeout}
	}
	return DeepRequest{Method: c.Method, URL: setSQLiQueryValue(c.URL, c.Field, payload), Timeout: opts.Timeout}
}

// probeSQLiOnLog 对日志线索生成的候选点做 SQL 注入验证。
func probeSQLiOnLog(ctx context.Context, client *DeepClient, origin, method, rawURL, body, logText string, opts LogicOptions) (sqlInjectionHit, bool) {
	cands := sqlInjectionCandidates(method, rawURL, body, logText, origin)
	if len(cands) == 0 {
		return sqlInjectionHit{}, false
	}
	dbHint := detectDBMSFromSQL(logText)
	timeBudget := 2
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		baseReq := buildSQLiReq(c, c.Orig, opts)
		base := client.Do(ctx, baseReq)
		if base.Error != "" || base.StatusCode == 0 {
			continue
		}
		baseErr := firstSQLiErr(base.Body)
		// 1) 报错型：注入单引号/双引号/括号，响应新增数据库报错特征即确认。
		for _, p := range []string{c.Orig + "'", c.Orig + `"`, c.Orig + "')"} {
			if ctx.Err() != nil {
				break
			}
			req := buildSQLiReq(c, p, opts)
			resp := client.Do(ctx, req)
			if resp.Error != "" {
				continue
			}
			if e := firstSQLiErr(resp.Body); e != "" && e != baseErr {
				return sqlInjectionHit{
					Found: true, Method: c.Method, URL: c.URL, Field: c.Field, Payload: p, Mode: "报错型",
					Detail: fmt.Sprintf("参数 %s 注入 %s 后响应出现数据库报错（%s），基线响应无此报错，确认 SQL 注入。", c.Field, p, e),
					Req:    formatLogicRequest(req), Resp: formatLogicResponse(resp),
				}, true
			}
		}
		// 2) 时间盲注：SLEEP(2) 等，需两次一致才确认（防网络抖动）。
		if timeBudget <= 0 {
			continue
		}
		for _, p := range sleepPayloads(c.Orig, dbHint) {
			if timeBudget <= 0 || ctx.Err() != nil {
				break
			}
			timeBudget--
			req := buildSQLiReq(c, p, opts)
			start := time.Now()
			resp := client.Do(ctx, req)
			took := time.Since(start)
			if resp.Error != "" {
				continue
			}
			// 基线必须快、注入后明显慢（≥1.8s 且比基线多 1.2s 以上）。
			if took < 1800*time.Millisecond || base.Elapsed > 1500*time.Millisecond || took < base.Elapsed+1200*time.Millisecond {
				continue
			}
			timeBudget = 0 // 只允许一次二次确认
			start2 := time.Now()
			resp2 := client.Do(ctx, req)
			took2 := time.Since(start2)
			if resp2.Error == "" && took2 >= 1800*time.Millisecond {
				return sqlInjectionHit{
					Found: true, Method: c.Method, URL: c.URL, Field: c.Field, Payload: p, Mode: "时间盲注",
					Detail: fmt.Sprintf("参数 %s 注入 %s 后响应耗时 %.2fs（基线 %.2fs），二次确认 %.2fs，确认时间盲注 SQL 注入。",
						c.Field, p, took.Seconds(), base.Elapsed.Seconds(), took2.Seconds()),
					Req: formatLogicRequest(req), Resp: formatLogicResponse(resp2),
				}, true
			}
		}
	}
	return sqlInjectionHit{}, false
}

// sqlInjectionHit 一次 SQL 注入确认结果。
type sqlInjectionHit struct {
	Found   bool
	Method  string
	URL     string
	Field   string
	Payload string
	Mode    string
	Detail  string
	Req     string
	Resp    string
}

func firstSQLiErr(body string) string {
	if m := reSQLiErrSig.FindString(body); m != "" {
		return strings.ToLower(m)
	}
	return ""
}

func detectDBMSFromSQL(text string) string {
	l := strings.ToLower(text)
	switch {
	case strings.Contains(l, "nvarchar") || strings.Contains(l, "[dbo]") || strings.Contains(l, "waitfor") || strings.Contains(l, " top "):
		return "mssql"
	case strings.Contains(l, "pg_sleep") || strings.Contains(l, "::") || strings.Contains(l, "ilike") || strings.Contains(l, "serial"):
		return "postgres"
	default:
		return "mysql"
	}
}

// sleepPayloads 按日志里的 SQL 方言给时间盲注 payload（2 秒）。
func sleepPayloads(orig, db string) []string {
	switch db {
	case "postgres":
		return []string{orig + "';SELECT pg_sleep(2)-- ", orig + " AND (SELECT 1 FROM pg_sleep(2))=1"}
	case "mssql":
		return []string{orig + "';WAITFOR DELAY '0:0:2'-- ", orig + ";WAITFOR DELAY '0:0:2'--"}
	default:
		return []string{orig + "' AND SLEEP(2)-- ", orig + " AND SLEEP(2)"}
	}
}
