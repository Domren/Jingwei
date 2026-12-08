package db

// 候选请求（B2）：当一条漏洞缺可重放的证明报文时，先按资产地址把「可能就是它」
// 的已抓请求列出来，让人或模型核实后绑定，而不是直接拒收。
//
// 类型放在 db 包而不是 evidence/agent：这两个包互相不可见（agent 不依赖 evidence
// 的具体实现，evidence 又要返回给 agent 用），候选只有 ID/URL/状态这类纯数据，
// 放中立层最省事。
type EvidenceCandidateQuery struct {
	TaskID   int64  `json:"task_id"`
	AssetURL string `json:"asset_url"` // scheme://host[:port]/path
	Method   string `json:"method,omitempty"`
	Since    int64  `json:"since,omitempty"` // 任务开始时间（unix），0=不限
	Limit    int    `json:"limit,omitempty"`
}

// TaskWindowStart 返回任务窗口的起点（unix）：首次运行时间优先，没有就用创建
// 时间。候选反查只在这个窗口内找——同一主机上一次任务的流量即使路径相同，也
// 不能证明本次跑过。
func (d *DB) TaskWindowStart(taskID int64) int64 {
	if d == nil || taskID <= 0 {
		return 0
	}
	var start int64
	_ = d.QueryRow(`SELECT COALESCE(EXTRACT(EPOCH FROM COALESCE(first_run_at, created_at))::bigint, 0)
		FROM tasks WHERE id=$1`, taskID).Scan(&start)
	return start
}

// EvidenceCandidate 是一条候选请求的索引信息（不含正文，正文用 traffic_get /
// 缓冲读取核对）。
type EvidenceCandidate struct {
	ID      string `json:"id"`
	Method  string `json:"method"`
	URL     string `json:"url"`
	Status  int    `json:"status"`
	TS      int64  `json:"ts"`
	ReqLen  int64  `json:"req_len"`
	RespLen int64  `json:"resp_len"`
	// Match 说明它凭什么被推荐：exact=方法与路径完全一致 / prefix=路径前缀 /
	// url=仅 URL 子串。推荐永远不是结论，核实仍要人做。
	Match string `json:"match"`
	// Source 标明候选来自哪：proxy=录制代理索引 / buffer=任务窗口缓冲。
	// buffer 的 ID 带 buf: 前缀，可以直接写进 traffic_refs（落库时提升为快照）。
	Source string `json:"source"`
}
