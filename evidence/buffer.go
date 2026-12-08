package evidence

import (
	"bytes"
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/internal/trafficbuf"
)

// 任务窗口缓冲与证据库之间的两条通道。
//
// 缓冲里的请求来自「没走录制代理的客户端」——外部工具、自建探针、绕过代理的库。
// 它们是真实发过的请求，但不在流量索引里。要让它们变成可交付的证据，只能走
// 两条路：
//  1. 候选提示：按资产地址把缓冲里的记录列出来，让人/模型核实后选择；
//  2. 直接提升：绑定 ref 写成 "buf:<条目 id>"，落库时读缓冲报文，按内容寻址
//     生成证据快照，并把该条目标记为已引用（此后不随任务清理）。
//
// 两条路都建立在同一个前提上：缓冲存的是**完整报文**。存裸正文就只能看不能用。

// SetBuffer 注入任务窗口缓冲（可为 nil：只支持代理流量）。
func (s *Store) SetBuffer(b *trafficbuf.Buffer) { s.Buf = b }

// Candidates 按资产地址反查候选：录制代理索引 + 任务窗口缓冲，合并去重后
// 按吻合度排序。返回的 ID 可以直接写进 traffic_refs（缓冲条目自带 buf: 前缀）。
func (s *Store) Candidates(ctx context.Context, q db.EvidenceCandidateQuery) ([]db.EvidenceCandidate, error) {
	if q.Limit <= 0 || q.Limit > 20 {
		q.Limit = 10
	}
	host, path := splitAssetURL(q.AssetURL)
	var out []db.EvidenceCandidate
	if s.Traffic != nil && host != "" {
		got, err := s.Traffic.Candidates(host, path, q.Method, q.Since, q.Limit)
		if err != nil {
			return nil, err
		}
		for _, c := range got {
			out = append(out, db.EvidenceCandidate{ID: c.ID, Method: c.Method, URL: c.URL, Status: c.Status,
				TS: c.TS, ReqLen: c.ReqLen, RespLen: c.RespLen, Match: c.Match, Source: c.SourceOf})
		}
	}
	if s.Buf != nil && q.TaskID > 0 && host != "" {
		entries, err := s.Buf.List(q.TaskID, 0)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if q.Since > 0 && e.TS < q.Since {
				continue
			}
			if !strings.EqualFold(hostOnly(e.Host), hostOnly(host)) {
				continue
			}
			m := candidateMatch(e.Method, e.Path, q.Method, path)
			if m == "" {
				continue
			}
			out = append(out, db.EvidenceCandidate{
				ID: "buf:" + e.ID, Method: e.Method, URL: e.URL, Status: e.Status,
				TS: e.TS, ReqLen: e.ReqLen, RespLen: e.RespLen, Match: m, Source: "buffer",
			})
		}
	}
	sortCandidates(out)
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

func splitAssetURL(raw string) (host, path string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", ""
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	return u.Host, p
}

func hostOnly(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

func candidateMatch(method, entryPath, wantMethod, wantPath string) string {
	if !strings.EqualFold(strings.TrimSpace(wantMethod), strings.TrimSpace(method)) {
		return ""
	}
	if wantPath == "" {
		return "url"
	}
	if entryPath == wantPath {
		return "exact"
	}
	if strings.HasPrefix(entryPath, strings.TrimSuffix(wantPath, "/")+"/") ||
		strings.HasPrefix(wantPath, strings.TrimSuffix(entryPath, "/")+"/") {
		return "prefix"
	}
	return ""
}

// rank 与 traffic.Candidates 同一口径：exact > prefix > url，非 5xx 优先，新的优先。
func sortCandidates(c []db.EvidenceCandidate) {
	rank := func(x db.EvidenceCandidate) int {
		switch x.Match {
		case "exact":
			return 0
		case "prefix":
			return 1
		default:
			return 2
		}
	}
	for i := 1; i < len(c); i++ {
		for j := i; j > 0; j-- {
			a, b := c[j-1], c[j]
			less := func(x, y db.EvidenceCandidate) bool {
				rx, ry := rank(x), rank(y)
				if rx != ry {
					return rx < ry
				}
				sx, sy := x.Status >= 500, y.Status >= 500
				if sx != sy {
					return !sx
				}
				return x.TS > y.TS
			}
			if less(b, a) {
				c[j-1], c[j] = c[j], c[j-1]
				continue
			}
			break
		}
	}
}

// IsBufferRef 判断一个 traffic_ref id 是不是缓冲条目（buf: 前缀）。
func IsBufferRef(id string) bool { return strings.HasPrefix(strings.TrimSpace(id), "buf:") }

// prepareRawExchange 把一份原始收发字节整理成证据快照（内容寻址）。
// sourceID 是快照的源标识：代理流量用它的 traffic id，缓冲条目用 buf:<id>。
func (s *Store) prepareRawExchange(ctx context.Context, ex RawExchange, sourceID string) (db.PreparedTrafficEvidence, bool, error) {
	reqHead, reqBody := splitRawPacket(ex.Request)
	respHead, respBody := splitRawPacket(ex.Response)
	if reqHead == "" {
		return db.PreparedTrafficEvidence{}, false, nil
	}
	reqHash, err := s.writeBody(bytes.NewReader([]byte(reqBody)), int64(len(reqBody)), "")
	if err != nil {
		return db.PreparedTrafficEvidence{}, false, err
	}
	respHash, err := s.writeBody(bytes.NewReader([]byte(respBody)), int64(len(respBody)), "")
	if err != nil {
		return db.PreparedTrafficEvidence{}, false, err
	}
	method, target := "GET", ""
	if fields := strings.Fields(packetFirstLine(reqHead)); len(fields) >= 2 {
		method, target = fields[0], fields[1]
	}
	u := target
	if strings.HasPrefix(target, "/") {
		if host := packetHeader(reqHead, "host"); host != "" {
			u = "http://" + host + target
		}
	}
	status := 0
	if fields := strings.Fields(packetFirstLine(respHead)); len(fields) >= 2 {
		status, _ = strconv.Atoi(fields[1])
	}
	role := strings.TrimSpace(ex.Role)
	if role == "" {
		role = "supporting"
	}
	captured := ex.CapturedAt
	if captured == 0 {
		captured = time.Now().Unix()
	}
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: sourceID,
		CapturedAt:      captured,
		URL:             u,
		Method:          method,
		Status:          status,
		ContentType:     packetHeader(respHead, "content-type"),
		ReqHead:         reqHead,
		RespHead:        respHead,
		ReqHash:         reqHash,
		RespHash:        respHash,
		ReqLen:          int64(len(reqBody)),
		RespLen:         int64(len(respBody)),
	}.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	return db.PreparedTrafficEvidence{
		Ref:      db.TrafficRef{Role: role, Note: strings.TrimSpace(ex.Note)},
		Snapshot: snap,
	}, true, nil
}

// prepareBufferRef 把一条缓冲记录提升为证据快照。
//
// 提升即「这条记录从此是证据」：先写快照（字节），再打 .ref 标记（证明该条目
// 已被引用，任务清理时保留）。顺序不能反——先标记再写快照，崩在中间会留下
// 「标记为证据但快照不存在」的孤儿。
func (s *Store) prepareBufferRef(ctx context.Context, taskID int64, ref db.TrafficRef) (db.PreparedTrafficEvidence, RawExchange, bool, error) {
	if s.Buf == nil {
		return db.PreparedTrafficEvidence{}, RawExchange{}, false, nil
	}
	id := strings.TrimPrefix(strings.TrimSpace(ref.TrafficID), "buf:")
	entries, err := s.Buf.List(taskID, 0)
	if err != nil {
		return db.PreparedTrafficEvidence{}, RawExchange{}, false, err
	}
	for _, e := range entries {
		if e.ID != id {
			continue
		}
		req, err := s.Buf.ReadPacket(e, "request")
		if err != nil {
			return db.PreparedTrafficEvidence{}, RawExchange{}, false, err
		}
		resp, err := s.Buf.ReadPacket(e, "response")
		if err != nil {
			return db.PreparedTrafficEvidence{}, RawExchange{}, false, err
		}
		if e.ReqTruncated || e.RespTruncated {
			return db.PreparedTrafficEvidence{}, RawExchange{}, false, errTruncatedBuffer
		}
		if len(req) == 0 {
			return db.PreparedTrafficEvidence{}, RawExchange{}, false, nil
		}
		ex := RawExchange{Request: string(req), Response: string(resp), Role: ref.Role, Note: ref.Note, CapturedAt: e.TS}
		p, ok, err := s.prepareRawExchange(ctx, ex, "buf:"+e.ID)
		if err != nil || !ok {
			return p, ex, ok, err
		}
		_ = s.Buf.MarkReferred(e)
		return p, ex, true, nil
	}
	return db.PreparedTrafficEvidence{}, RawExchange{}, false, nil
}

type bufferError string

func (e bufferError) Error() string { return string(e) }

// errTruncatedBuffer 表示这条缓冲记录被截断，不能作为报告证据。
const errTruncatedBuffer = bufferError("缓冲记录正文被截断（超过 2MB），不能作为证据：请改用走录制代理的请求，或拆分请求后重发")
