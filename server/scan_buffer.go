package server

import (
	"strings"
	"time"

	"github.com/Domren/jingwei/scanner"
)

// 外部工具的结构化输出进任务窗口（B3）。
//
// nuclei 的 -jsonl 结果里带 -irr / -store-resp 采集的真实收发。这份数据比代理
// 更可靠：代理可能被工具忽略（不走 HTTP_PROXY、或用户关了抓包），而结构化输出
// 一定带着本次命中的请求与响应。
//
// 口径：
//   - 只导入「请求与响应都有」的条目——只有请求等于没有证据；
//   - 截断的报文照原样进，截断标记由候选侧判断（报告只接受未截断的证明）；
//   - 同一条命中重复导入不致命：缓冲按任务、任务结束即清，重复只会多一条候选。
func (s *Server) importToolTraffic(taskID int64, results []scanner.NucleiResult) {
	if s == nil || s.m == nil || s.m.trafficBuf == nil || taskID <= 0 {
		return
	}
	for _, res := range results {
		req := strings.TrimSpace(res.Request)
		resp := strings.TrimSpace(res.Response)
		if req == "" || resp == "" {
			continue
		}
		ts := parseToolTimestamp(res.Timestamp)
		if _, err := s.m.trafficBuf.Import(taskID, requestMethod(res.Request), res.MatchedAt,
			[]byte(res.Request), []byte(res.Response), ts); err != nil {
			continue // 缓冲是尽力而为：写不进去也不能让扫描落库失败
		}
	}
}

// requestMethod 取报文请求行里的方法；取不到按 GET（nuclei 的 raw 请求可能不以
// 标准请求行开头，此时方法对候选排序影响很小，路径仍可匹配）。
func requestMethod(raw string) string {
	line := strings.TrimSpace(strings.SplitN(strings.ReplaceAll(raw, "\r\n", "\n"), "\n", 2)[0])
	fields := strings.Fields(line)
	if len(fields) >= 2 {
		switch strings.ToUpper(fields[0]) {
		case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
			return strings.ToUpper(fields[0])
		}
	}
	return "GET"
}

// parseToolTimestamp 解析 nuclei 的 RFC3339 时间戳；解析不了就用当前时间。
func parseToolTimestamp(raw string) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.Unix()
	}
	return 0
}
