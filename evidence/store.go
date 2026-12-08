// Package evidence preserves finding evidence independently of disposable traffic.
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Domren/jingwei/blob"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/internal/trafficbuf"
	"github.com/Domren/jingwei/report"
	"github.com/Domren/jingwei/traffic"
)

type Store struct {
	DB      *db.DB
	Traffic *traffic.Traffic
	// Buf 是任务窗口缓冲（可为 nil）：缓冲里的请求没走录制代理，需要单独提升
	// 成证据快照，见 evidence/buffer.go。
	Buf *trafficbuf.Buffer
	// Blobs 是大对象存储（截图等）。nil 时截图退回 base64 入库——
	// 只在极端降级场景出现，正常启动一定有值。
	Blobs *blob.Store
	Dir   string
}

func New(pg *db.DB, tr *traffic.Traffic, dir string) *Store {
	return &Store{DB: pg, Traffic: tr, Dir: dir}
}

// RawExchange is an unredacted request/response pair captured by a scanner
// outside the traffic store. SaveRawExchanges splits, hashes and persists the
// wire bytes so the finding keeps a replayable reproduction sequence.
type RawExchange struct {
	Request  string
	Response string
	Role     string
	Note     string
	// CapturedAt is when the exchange happened, in Unix seconds. It is part of the
	// snapshot identity, so saving the same bytes twice only dedupes when the
	// caller states the same instant; zero means "now".
	CapturedAt int64
}

func splitRawPacket(raw string) (head, body string) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.TrimLeft(raw, "\n")
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		head, body = raw[:i], raw[i+2:]
	} else {
		head = raw
	}
	return strings.TrimRight(head, "\n"), body
}

func packetFirstLine(head string) string {
	for _, line := range strings.Split(head, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

func packetHeader(head, name string) string {
	name = strings.ToLower(name) + ":"
	for _, line := range strings.Split(head, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), name) {
			return strings.TrimSpace(strings.TrimSpace(line)[len(name):])
		}
	}
	return ""
}

// SaveRawExchanges appends a scanner's reproduction sequence to a finding.
// Snapshots are content addressed, so re-running the same scan is idempotent.
func (s *Store) SaveRawExchanges(ctx context.Context, findingID int64, exchanges []RawExchange) error {
	if findingID <= 0 || len(exchanges) == 0 {
		return nil
	}
	prepared := make([]db.PreparedTrafficEvidence, 0, len(exchanges))
	for _, ex := range exchanges {
		p, ok, err := s.prepareRawExchange(ctx, ex, "")
		if err != nil {
			return err
		}
		if ok {
			prepared = append(prepared, p)
		}
	}
	if len(prepared) == 0 {
		return nil
	}
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		return db.AddFindingTrafficTx(tx, findingID, prepared)
	})
}

func hashPath(dir, hash string) (string, error) {
	if len(hash) != 64 {
		return "", errors.New("invalid evidence hash")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return "", errors.New("invalid evidence hash")
	}
	return filepath.Join(dir, "blobs", hash[:2], hash+".bin"), nil
}

func verifyFile(path, hash string, length int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != length || hex.EncodeToString(h.Sum(nil)) != hash {
		return fmt.Errorf("证据正文校验失败: %s", hash)
	}
	return nil
}

// A new body becomes visible only after a durable write. Failed SQL commits may
// leave unreferenced files; GC reaps those after a full day's grace period.
func (s *Store) writeBody(r io.Reader, expectedLength int64, expectedHash string) (hash string, err error) {
	stage := filepath.Join(s.Dir, ".staging")
	if err = os.MkdirAll(stage, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(stage, "body-")
	if err != nil {
		return "", err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		return "", err
	}
	hash = hex.EncodeToString(h.Sum(nil))
	if n != expectedLength {
		return "", fmt.Errorf("正文不完整: 预期 %d 字节，读取 %d 字节", expectedLength, n)
	}
	if expectedHash != "" && expectedHash != hash {
		return "", errors.New("原始流量正文哈希不匹配")
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return "", err
	}
	if _, err = os.Stat(path); err == nil {
		if err = verifyFile(path, hash, n); err != nil {
			return "", err
		}
		// Refresh the grace period for a restored but not-yet-committed body.
		now := time.Now()
		return hash, os.Chtimes(path, now, now)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer d.Close()
	return hash, d.Sync()
}

// StageFindingsExport freezes bindings/report versions and makes private body
// copies before the HTTP response is started. The caller owns and removes dest.
func (s *Store) StageFindingsExport(ctx context.Context, findings []*db.DBFinding, dest string, copyBodies bool) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var snapshots []db.TrafficEvidenceSnapshot
		for _, f := range findings {
			list, err := db.FindingTrafficTx(tx, f.ID)
			if err != nil {
				return err
			}
			f.TrafficBindings = list.Bindings
			f.TrafficCount = len(list.Bindings)
			f.EvidenceVersion = list.Version
			f.ReportEvidenceVersion = list.ReportVersion
			if err = tx.QueryRow(`SELECT report FROM findings WHERE id=$1`, f.ID).Scan(&f.Report); err != nil {
				return err
			}
			for _, b := range list.Bindings {
				snapshots = append(snapshots, b.Snapshot)
			}
		}
		if copyBodies {
			return s.copySnapshots(snapshots, dest)
		}
		return nil
	})
}

// rawPacket is the complete wire text of the exchange chosen to prove a
// finding, captured while its bodies stream to the evidence store.
type rawPacket struct {
	Request  string
	Response string
}

// maxCapturedPacketBody bounds the per-side body copied for the stored packet.
// The full body still reaches the blob file through the tee; this copy only
// feeds findings.http_request/http_response.
const maxCapturedPacketBody = 128 << 10

// cappedBuffer keeps the first limit bytes written and drops the rest without
// failing the writer, so the streamed blob copy stays complete.
type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if n := c.limit - c.buf.Len(); n > 0 {
		if len(p) < n {
			n = len(p)
		}
		c.buf.Write(p[:n])
	}
	return len(p), nil
}

// primaryTrafficRef picks the binding that best proves the finding. Refs keep
// the agent's reproduction order, so role rank (then that order) decides.
func primaryTrafficRef(refs []db.TrafficRef) string {
	rank := map[string]int{"proof": 0, "verification": 1, "supporting": 2, "baseline": 3}
	best, bestRank := "", len(rank)
	for _, ref := range refs {
		r, ok := rank[ref.Role]
		if !ok {
			r = 2
		}
		if best == "" || r < bestRank {
			best, bestRank = ref.TrafficID, r
		}
	}
	return best
}

func joinRawPacket(head string, body []byte) string {
	head = strings.TrimRight(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	body = []byte(strings.ToValidUTF8(string(body), "\uFFFD"))
	if head == "" && len(body) == 0 {
		return ""
	}
	return head + "\r\n\r\n" + string(body)
}

func (s *Store) prepare(ctx context.Context, taskID int64, refs []db.TrafficRef) (out []db.PreparedTrafficEvidence, packet rawPacket, err error) {
	refs, err = db.NormalizeTrafficRefs(refs)
	if err != nil {
		return nil, rawPacket{}, err
	}
	out = make([]db.PreparedTrafficEvidence, 0, len(refs))
	if len(refs) == 0 {
		return out, rawPacket{}, nil
	}
	byID := map[string]db.TrafficRef{}
	for _, ref := range refs {
		byID[ref.TrafficID] = ref
	}
	// 缓冲条目（buf: 前缀）不在流量索引里，先就地提升为快照，其余交给代理索引。
	var bufPacket rawPacket
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		if !IsBufferRef(ref.TrafficID) || s.Buf == nil {
			ids = append(ids, ref.TrafficID)
			continue
		}
		p, ex, ok, err := s.prepareBufferRef(ctx, taskID, ref)
		if err != nil {
			return nil, rawPacket{}, err
		}
		if !ok {
			return nil, rawPacket{}, fmt.Errorf("缓冲记录 %s 不存在（可能已随任务清理）", ref.TrafficID)
		}
		out = append(out, p)
		if strings.EqualFold(p.Ref.Role, "proof") && bufPacket.Request == "" {
			bufPacket = rawPacket{Request: ex.Request, Response: ex.Response}
		}
	}
	if len(ids) == 0 {
		return out, bufPacket, nil
	}
	primary := primaryTrafficRef(refs)
	var primaryHead, primaryRespHead string
	var reqBody, respBody cappedBuffer
	reqBody.limit, respBody.limit = maxCapturedPacketBody, maxCapturedPacketBody
	err = s.Traffic.ReadEvidence(ctx, ids, func(e traffic.EvidenceExchange) error {
		reqSrc, respSrc := e.Request, e.Response
		if e.ID == primary {
			reqSrc = io.TeeReader(e.Request, &reqBody)
			respSrc = io.TeeReader(e.Response, &respBody)
		}
		rh, err := s.writeBody(reqSrc, e.ReqLen, e.ReqHash)
		if err != nil {
			return err
		}
		ph, err := s.writeBody(respSrc, e.RespLen, e.RespHash)
		if err != nil {
			return err
		}
		v := db.TrafficEvidenceSnapshot{SourceTrafficID: e.ID, CapturedAt: e.TS, URL: e.URL, Method: e.Method, Status: e.Status, ContentType: e.ContentType,
			ReqHead: e.ReqHead, RespHead: e.RespHead, ReqHash: rh, RespHash: ph, ReqLen: e.ReqLen, RespLen: e.RespLen}
		// Raw wire bytes: normalize once here so the ID, the stored row and every
		// downstream consumer (archive, API responses) all see the same text.
		v = v.Normalize()
		v.ID = db.TrafficSnapshotID(v)
		if e.ID == primary {
			primaryHead, primaryRespHead = v.ReqHead, v.RespHead
		}
		out = append(out, db.PreparedTrafficEvidence{Ref: byID[e.ID], Snapshot: v})
		return nil
	})
	if err != nil {
		return nil, rawPacket{}, err
	}
	packet = rawPacket{
		Request:  joinRawPacket(primaryHead, reqBody.buf.Bytes()),
		Response: joinRawPacket(primaryRespHead, respBody.buf.Bytes()),
	}
	if packet.Request == "" && bufPacket.Request != "" {
		packet = bufPacket
	}
	return out, packet, nil
}

func (s *Store) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (out *db.RecordedFinding, err error) {
	// B6：落库前补全参数来源（机械解析 + 流量反推），模型填的 inferred 能被真实
	// 来源替换。放在事务外：反推要读缓冲文件，不该占着证据锁。
	s.enrichParamSources(ctx, in.TaskID, in.Reproduction)
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		prepared, packet, err := s.prepare(ctx, in.TaskID, refs)
		if err != nil {
			return err
		}
		// HTTP findings carry their proof as bound traffic; persist the decisive
		// exchange's wire bytes so the detail page and report never have to say
		// "no raw packet captured" while a binding exists.
		if strings.TrimSpace(in.Protocol) == "" {
			if strings.TrimSpace(in.RawRequest) == "" {
				in.RawRequest = packet.Request
			}
			if strings.TrimSpace(in.RawResponse) == "" {
				in.RawResponse = packet.Response
			}
		}
		// 准入判定（C1/C2）：用证明报文的响应正文对照该类最小证实标准。
		// 必须在事务内算：判定结果与漏洞行要么一起落库，要么都不落。
		in.EvidenceVerdict, in.EvidenceVerdictReason = s.assessVerdict(in, prepared, packet)
		out, err = db.RecordFindingTx(ctx, tx, in, prepared)
		return err
	})
	if err == nil && out != nil {
		// 先落一份无 LLM 的确定性报告；报告 Agent 若启用，会在随后用更完整的
		// 证据覆盖它。写入失败不影响漏洞本身。
		auto := report.BuildFindingReport(report.FindingReportInput{
			FindingID:    out.FindingID,
			Name:         in.Name,
			VulnClass:    in.VulnClass,
			Severity:     in.Severity,
			Status:       db.FindingPending,
			Summary:      in.Summary,
			Evidence:     in.Evidence,
			Confidence:   in.Confidence, // 非 observed 的证据不进正式报告正文
			Source:       "Agent 上报（" + in.Worker + "）",
			HTTPRequest:  reportPacketText(in.RawRequest),
			HTTPResponse: reportPacketText(in.RawResponse),
			GeneratedAt:  time.Now(),
		})
		if reportErr := s.DB.SetFindingAutoReport(out.FindingID, auto); reportErr != nil {
			log.Printf("[evidence] 生成自动报告失败 finding=%d: %v", out.FindingID, reportErr)
		}
	}
	return
}

// reportPacketText makes a stored packet safe to embed in the markdown report.
func reportPacketText(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ToValidUTF8(s, "\uFFFD")
}

func (s *Store) Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (out *db.FindingTraffic, err error) {
	var taskID int64
	// 缓冲条目按任务窗口定位，绑定前先取该漏洞所属任务（找不到就只按代理索引解析）。
	_ = s.DB.QueryRowContext(ctx, "SELECT COALESCE(task_id,0) FROM findings WHERE id=$1", findingID).Scan(&taskID)
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		prepared, packet, err := s.prepare(ctx, taskID, refs)
		if err != nil {
			return err
		}
		if err = db.AddFindingTrafficTx(tx, findingID, prepared); err != nil {
			return err
		}
		if _, err = db.FillFindingRawPacketsTx(tx, findingID, packet.Request, packet.Response); err != nil {
			return err
		}
		out, err = db.FindingTrafficTx(tx, findingID)
		return err
	})
	if err == nil {
		// 后补流量：把已记录的复现步骤重新对到刚绑定的报文上。失败只影响报告里
		// 「步骤↔报文」的跳转，不影响绑定本身，所以不向上报错。
		if relinkErr := s.DB.ReResolveFindingReproduction(ctx, findingID); relinkErr != nil {
			log.Printf("[evidence] 复现步骤重新关联流量失败 finding=%d: %v", findingID, relinkErr)
		}
	}
	return
}

func (s *Store) WithBinding(ctx context.Context, findingID, bindingID int64, fn func(db.FindingTrafficBinding) error) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		list, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		for _, b := range list.Bindings {
			if b.ID == bindingID {
				return fn(b)
			}
		}
		return db.ErrEvidenceNotFound
	})
}

// Binding resolves one binding's metadata under the evidence lock and releases
// the lock before returning. Callers that then stream a body to a client must
// use this instead of WithBinding: verifyFile+io.Copy is O(body size), so a
// large download (or a slow client) holding WithEvidenceTx would block every
// evidence write process-wide. Reading the blob afterwards is safe — blobs are
// content-addressed and GC only reaps unreferenced files after a 24h grace
// period, and an already-open fd survives an unlink regardless.
func (s *Store) Binding(ctx context.Context, findingID, bindingID int64) (db.FindingTrafficBinding, error) {
	var out db.FindingTrafficBinding
	err := s.WithBinding(ctx, findingID, bindingID, func(b db.FindingTrafficBinding) error {
		out = b
		return nil
	})
	return out, err
}

// OpenBody may be called without holding the evidence lock; see Binding.
func (s *Store) OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error) {
	hash, length := snapshot.ReqHash, snapshot.ReqLen
	if side == "response" {
		hash, length = snapshot.RespHash, snapshot.RespLen
	} else if side != "request" {
		return nil, 0, errors.New("side 必须为 request 或 response")
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return nil, 0, err
	}
	if err = verifyFile(path, hash, length); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	return f, length, err
}

// CopySnapshots is used by both report downloads and portable task archives.
// The destination owns real copies, never links into either disposable store.
func (s *Store) CopySnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error { return s.copySnapshots(snapshots, dest) })
}

// emptyBodySHA256 是零字节正文的固定摘要。空正文没有内容可校验，允许在源
// blob 缺失时无损还原，避免一条历史证据拖垮整份交付件导出。
const emptyBodySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func (s *Store) copySnapshots(snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	for _, v := range snapshots {
		for _, side := range []string{"request", "response"} {
			if err := func() error {
				hash, length := v.ReqHash, v.ReqLen
				if side == "response" {
					hash, length = v.RespHash, v.RespLen
				}
				target, err := hashPath(dest, hash)
				if err != nil {
					return err
				}
				if err = os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					return err
				}
				if length == 0 && strings.EqualFold(hash, emptyBodySHA256) {
					if _, statErr := os.Stat(target); statErr == nil {
						return verifyFile(target, hash, 0)
					} else if !os.IsNotExist(statErr) {
						return statErr
					}
					return os.WriteFile(target, nil, 0o600)
				}
				f, bodyLen, err := s.OpenBody(v, side)
				if err != nil {
					return err
				}
				defer f.Close()
				out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
				if os.IsExist(err) {
					return verifyFile(target, hash, bodyLen)
				}
				if err != nil {
					return err
				}
				_, copyErr := io.Copy(out, f)
				syncErr := out.Sync()
				closeErr := out.Close()
				return errors.Join(copyErr, syncErr, closeErr)
			}(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) InstallSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string) error {
	return s.WithInstalledSnapshots(ctx, snapshots, source, func() error { return nil })
}

// WithInstalledSnapshots pins installed bodies until the metadata restore finishes.
// The callback must not acquire another evidence advisory lock.
func (s *Store) WithInstalledSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string, restore func() error) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error {
		for _, v := range snapshots {
			if v.ID != db.TrafficSnapshotID(v) {
				return errors.New("归档证据快照元数据哈希不匹配")
			}
			for _, body := range []struct {
				hash   string
				length int64
			}{{v.ReqHash, v.ReqLen}, {v.RespHash, v.RespLen}} {
				if err := func() error {
					path, err := hashPath(source, body.hash)
					if err != nil {
						return err
					}
					f, err := os.Open(path)
					if err != nil {
						return err
					}
					defer f.Close()
					_, err = s.writeBody(f, body.length, body.hash)
					return err
				}(); err != nil {
					return err
				}
			}
		}
		return restore()
	})
}

func (s *Store) Collect(ctx context.Context, now time.Time) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=$1
WHERE unreferenced_at IS NULL AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM traffic_evidence_snapshots s WHERE unreferenced_at<$1
AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now.Add(-24*time.Hour)); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT req_hash FROM traffic_evidence_snapshots UNION SELECT resp_hash FROM traffic_evidence_snapshots`)
		if err != nil {
			return err
		}
		refs := map[string]bool{}
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return err
			}
			refs[hash] = true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, root := range []string{filepath.Join(s.Dir, "blobs"), filepath.Join(s.Dir, ".staging")} {
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if os.IsNotExist(err) {
					return nil
				}
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				if refs[strings.TrimSuffix(entry.Name(), ".bin")] {
					return nil
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if now.Sub(info.ModTime()) < 24*time.Hour {
					return nil
				}
				return os.Remove(path)
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RunGC(ctx context.Context) {
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			if err := s.Collect(ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("[evidence] cleanup failed: %v", err)
			}
		}
	}
}
