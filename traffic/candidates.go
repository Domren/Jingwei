package traffic

import (
	"database/sql"
	"net/url"
	"sort"
	"strings"
)

// Candidate 是「可能就是这条漏洞证明」的一条已抓流量。
//
// 为什么要有它：模型经常在报文证据上偷懒——漏洞结论写得对，但没绑流量，于是
// 报告里没法重放。旧实现直接拒收，把唯一的补救机会也堵死了；正确顺序是先按
// 资产地址把候选捞出来给人/模型看，确实没有才降级。候选只是**提示**：绑定仍然
// 要人（或模型用 traffic_get 核实后）确认，平台不代替判断证据是否支持结论。
type Candidate struct {
	ID       string `json:"id"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   int    `json:"status"`
	TS       int64  `json:"ts"`
	ReqLen   int64  `json:"req_len"`
	RespLen  int64  `json:"resp_len"`
	Match    string `json:"match"`  // exact=方法与路径都一致 prefix=路径前缀 url=URL 子串
	SourceOf string `json:"source"` // proxy=录制代理 buffer=任务窗口缓冲
}

// Candidates 按资产地址反查候选流量。
//
// 过滤顺序由严到宽：先同方法同路径，再同方法路径前缀，最后放宽到 URL 子串
// （大小写不敏感）。放宽的都会标在 Match 上，绑定时人一眼能看出凭什么被推荐。
func (t *Traffic) Candidates(host, path, method string, since int64, limit int) ([]Candidate, error) {
	if t == nil || t.db == nil {
		return nil, nil
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	rows, err := t.db.Query(`SELECT id, COALESCE(ts,0), COALESCE(method,''), COALESCE(url,''),
		COALESCE(status,0), COALESCE(req_len,0), COALESCE(resp_len,0)
		FROM exchanges
		WHERE (lower(host)=? OR lower(host) LIKE ?) AND COALESCE(ts,0)>=?
		ORDER BY ts DESC LIMIT ?`, host, host+":%", since, limit*8)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Candidate
	for rows.Next() {
		var c Candidate
		if err := rows.Scan(&c.ID, &c.TS, &c.Method, &c.URL, &c.Status, &c.ReqLen, &c.RespLen); err != nil {
			return nil, err
		}
		c.SourceOf = "proxy"
		m := candidateMatch(c, path, method)
		if m == "" {
			continue
		}
		c.Match = m
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortCandidates(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// candidateMatch 判定一条流量与目标端点的吻合程度，空串表示不吻合。
func candidateMatch(c Candidate, wantPath, wantMethod string) string {
	methodOK := strings.EqualFold(strings.TrimSpace(wantMethod), strings.TrimSpace(c.Method))
	if !methodOK {
		return ""
	}
	p := urlPath(c.URL)
	want := strings.TrimSpace(wantPath)
	if want != "" {
		if p == want {
			return "exact"
		}
		if strings.HasPrefix(p, strings.TrimSuffix(want, "/")+"/") || strings.HasPrefix(want, strings.TrimSuffix(p, "/")+"/") {
			return "prefix"
		}
		return ""
	}
	return "url"
}

func urlPath(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	if u.Path == "" {
		return "/"
	}
	return u.Path
}

// sortCandidates 按吻合度、时间、状态排序：exact 优先，其次更新的、非 5xx 的。
func sortCandidates(c []Candidate) {
	rank := func(x Candidate) int {
		switch x.Match {
		case "exact":
			return 0
		case "prefix":
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(c, func(i, j int) bool {
		ri, rj := rank(c[i]), rank(c[j])
		if ri != rj {
			return ri < rj
		}
		si, sj := c[i].Status >= 500, c[j].Status >= 500
		if si != sj {
			return !si
		}
		return c[i].TS > c[j].TS
	})
}

// CandidateByID 取一条候选（核对展示用）。
func (t *Traffic) CandidateByID(id string) (Candidate, bool, error) {
	if t == nil || t.db == nil {
		return Candidate{}, false, nil
	}
	var c Candidate
	err := t.db.QueryRow(`SELECT id, COALESCE(ts,0), COALESCE(method,''), COALESCE(url,''),
		COALESCE(status,0), COALESCE(req_len,0), COALESCE(resp_len,0) FROM exchanges WHERE id=?`, id).
		Scan(&c.ID, &c.TS, &c.Method, &c.URL, &c.Status, &c.ReqLen, &c.RespLen)
	if err == sql.ErrNoRows {
		return Candidate{}, false, nil
	}
	if err != nil {
		return Candidate{}, false, err
	}
	c.SourceOf = "proxy"
	return c, true, nil
}
