// Package trafficbuf 是「任务窗口流量缓冲」：把本任务向目标发出的每一次请求
// 按任务落盘，任务结束即清。
//
// 为什么需要它，而不是只用录制代理：
//   - 录制代理要求客户端显式走代理。外部工具（nuclei、sqlmap）、自建客户端、
//     甚至某些库的直连路径根本不看 HTTP_PROXY，这些请求在代理里没有记录，可
//     漏洞的证明往往正是它们发的；
//   - 代理的索引是全量、长期的，回答不了「这条请求是不是**本次任务**发的」；
//     判定一条漏洞时最需要的就是这个归属。
//
// 因此这里挂在 HTTP 出口（internal/httpc）上，用 ctx 里的任务归属分目录落盘。
// 三条纪律：
//  1. 绝不阻塞请求：投递到带缓冲的通道，通道满就丢记录（丢记录可以，拖慢请求不行）；
//  2. 只留任务窗口：任务结束清目录，跨任务残留 24h 兜底清；
//  3. 被提升为证据的条目永久保留（打 .ref 标记），不随任务清理消失。
package trafficbuf

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Domren/jingwei/internal/httpc"
)

// maxBody 是单条请求/响应正文的落盘上限。超过就截断并标记 truncated——
// 报告只接受未截断的证明报文，所以这个标记必须诚实地写下来。
const maxBody = 2 << 20

// queueSize 是记录通道容量。取值原则：够吸收一次工具批量扫描的突发，又不至于
// 让一次失控的请求洪流吃掉内存（每条记录只是元数据，正文在写盘时才读）。
const queueSize = 1024

// EntryMeta 是一条缓冲记录的元数据（index.jsonl 的一行）。
type EntryMeta struct {
	ID            string `json:"id"`
	TaskID        int64  `json:"task_id,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
	TS            int64  `json:"ts"`
	Method        string `json:"method"`
	URL           string `json:"url"`
	Host          string `json:"host"`
	Path          string `json:"path"`
	Status        int    `json:"status,omitempty"`
	Error         string `json:"error,omitempty"`
	ReqLen        int64  `json:"req_len"`
	RespLen       int64  `json:"resp_len"`
	ReqTruncated  bool   `json:"req_truncated,omitempty"`
	RespTruncated bool   `json:"resp_truncated,omitempty"`
	HasResponse   bool   `json:"has_response"`
	// ContentType 是响应头里的 Content-Type：参数来源反推（B6）要靠它区分
	// JS / JSON / HTML 文档，缺了就只能按后缀猜。
	ContentType string `json:"content_type,omitempty"`
	Referred    bool   `json:"referred,omitempty"` // 被提升为证据（不参与清理）
}

// Buffer 是落盘的缓冲实现，同时实现 httpc.Recorder。
type Buffer struct {
	root     string
	drops    atomic.Int64
	seq      atomic.Int64
	queue    chan job
	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

type job struct {
	meta  EntryMeta
	req   []byte
	resp  []byte
	task  int64
	shard string
}

// New 创建缓冲并启动写盘协程。root 是数据目录下的 tmp/traffic-buffer。
func New(root string) (*Buffer, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("流量缓冲目录为空")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	b := &Buffer{root: root, queue: make(chan job, queueSize), stop: make(chan struct{})}
	b.wg.Add(1)
	go b.loop()
	return b, nil
}

// Import 直接写入一条完整报文（外部工具的结构化输出路径）。
//
// 为什么要这条口：nuclei/sqlmap 这类工具自己发请求，代理注入可能被它忽略（或用户
// 关了抓包），但它的 -json 输出里带着真实收发。把这份结构化输出按同一布局写进
// 任务窗口，候选反查与证据提升就能像对待缓冲记录一样对待它，不必区分来源。
//
// 同步写：调用方是扫描的落库路径，本来就在写库，多一次小文件写不会拖慢什么；
// 异步反而会让「刚跑完的扫描」在候选列表里暂时缺条。
func (b *Buffer) Import(taskID int64, method, url string, req, resp []byte, ts int64) (string, error) {
	if b == nil || taskID <= 0 || len(req) == 0 {
		return "", nil
	}
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	u, err := urlParse(url)
	if err != nil {
		return "", err
	}
	meta := EntryMeta{
		ID:          b.nextID(),
		TaskID:      taskID,
		TS:          ts,
		Method:      method,
		URL:         url,
		Host:        u.Host,
		Path:        u.Path,
		HasResponse: len(resp) > 0,
		ReqLen:      int64(len(req)),
		RespLen:     int64(len(resp)),
	}
	if meta.Path == "" {
		meta.Path = "/"
	}
	if status := packetStatus(resp); status > 0 {
		meta.Status = status
	}
	if err := b.write(job{meta: meta, req: req, resp: resp, shard: shardName(taskID, "")}); err != nil {
		return "", err
	}
	return meta.ID, nil
}

// urlParse 只在 Import 用：导入来源的 URL 可能缺 scheme，补一个再解析，
// 免得整条记录因为「没有 http://」被丢掉。
func urlParse(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return &url.URL{}, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	return url.Parse(raw)
}

// packetStatus 从响应报文里取状态码（"HTTP/1.1 200 OK" 的第二段）。
func packetStatus(resp []byte) int {
	line := resp
	if i := bytes.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(strings.TrimSpace(string(line)))
	if len(fields) < 2 {
		return 0
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return n
}

// Root 返回缓冲根目录（启动对账与清理用）。
func (b *Buffer) Root() string { return b.root }

// Drops 返回因通道满而丢弃的记录数（监控/日志用）。
func (b *Buffer) Drops() int64 { return b.drops.Load() }

// Close 停止写盘协程并等待队列落盘。
func (b *Buffer) Close() error {
	if b == nil {
		return nil
	}
	b.stopOnce.Do(func() { close(b.stop) })
	b.wg.Wait()
	return nil
}

// Record 实现 httpc.Recorder。
//
// 必须快：这里只做「复制可见的字节 + 投递」，写文件全在后台协程。请求正文用
// GetBody 复制（发送方已消费），响应正文用 tee 包装——调用方读多少我们收多少，
// 读完 Close 时落盘。
func (b *Buffer) Record(req *http.Request, resp *http.Response, err error) {
	if b == nil || req == nil {
		return
	}
	if req.Method == "CONNECT" {
		return
	}
	task, session := httpc.TaskOf(req.Context())
	if task <= 0 && session == "" {
		return // 无归属（如模型调用自己的 API）不记录，避免污染任务窗口
	}
	u := req.URL
	if u == nil {
		return
	}
	host := u.Host
	if host == "" {
		host = req.Host
	}
	meta := EntryMeta{
		ID:        b.nextID(),
		TaskID:    task,
		SessionID: session,
		TS:        time.Now().Unix(),
		Method:    req.Method,
		URL:       redactURL(u),
		Host:      host,
		Path:      u.Path,
	}
	if err != nil {
		meta.Error = err.Error()
	}
	reqBody, reqTrunc := requestBody(req)
	meta.ReqLen = int64(len(reqBody))
	meta.ReqTruncated = reqTrunc
	// 存的是**完整报文**（请求行+头+空行+正文），不是裸正文：缓冲里的候选要能
	// 被直接提升为证据快照，报告里贴的就是这份字节。
	reqPacket := buildRequestPacket(req, reqBody)
	if resp != nil {
		meta.Status = resp.StatusCode
		meta.HasResponse = true
		meta.ContentType = resp.Header.Get("Content-Type")
		meta.RespLen = resp.ContentLength
	}
	shard := shardName(task, session)
	if resp != nil && resp.Body != nil {
		resp.Body = &teeBody{src: resp.Body, buf: &bytes.Buffer{}, b: b, meta: meta, req: reqPacket,
			respHead: buildResponseHead(resp), shard: shard}
		return
	}
	b.enqueue(job{meta: meta, req: reqPacket, shard: shard})
}

func (b *Buffer) nextID() string {
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	return fmt.Sprintf("%d-%s", time.Now().UnixNano(), hex.EncodeToString(raw[:]))
}

func (b *Buffer) enqueue(j job) {
	select {
	case b.queue <- j:
	default:
		b.drops.Add(1)
	}
}

func (b *Buffer) loop() {
	defer b.wg.Done()
	for {
		select {
		case j := <-b.queue:
			if err := b.write(j); err != nil {
				log.Printf("[trafficbuf] 落盘失败 task=%d: %v", j.meta.TaskID, err)
			}
		case <-b.stop:
			for {
				select {
				case j := <-b.queue:
					if err := b.write(j); err != nil {
						log.Printf("[trafficbuf] 落盘失败 task=%d: %v", j.meta.TaskID, err)
					}
				default:
					return
				}
			}
		}
	}
}

// write 把一条记录写成 <shard>/<id>/{request.http,response.http,meta.json}，
// 并追加一行索引。先写字节、再写索引：索引行是「这份记录可读」的承诺。
func (b *Buffer) write(j job) error {
	dir := filepath.Join(b.root, j.shard, j.meta.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if len(j.req) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "request.http"), j.req, 0o600); err != nil {
			return err
		}
	}
	if len(j.resp) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "response.http"), j.resp, 0o600); err != nil {
			return err
		}
	}
	raw, _ := json.Marshal(j.meta)
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), raw, 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(b.root, j.shard, "index.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	return err
}

// teeBody 在调用方读取响应正文的同时把字节抄一份，读完（或 Close）时落盘。
//
// 为什么不在 Record 里同步读完：那会把每个请求都变成「等正文下载完才返回」，
// 大文件下载会直接卡住整个任务。这里用调用方自己的读取节奏，零额外等待。
type teeBody struct {
	src       io.ReadCloser
	buf       *bytes.Buffer
	b         *Buffer
	meta      EntryMeta
	req       []byte
	respHead  []byte
	shard     string
	truncated bool
	once      sync.Once
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.src.Read(p)
	if n > 0 && !t.truncated {
		if t.buf.Len()+n > maxBody {
			room := maxBody - t.buf.Len()
			if room > 0 {
				t.buf.Write(p[:room])
			}
			t.truncated = true
		} else {
			t.buf.Write(p[:n])
		}
	}
	if err == io.EOF {
		t.flush()
	}
	return n, err
}

func (t *teeBody) Close() error {
	t.flush()
	return t.src.Close()
}

func (t *teeBody) flush() {
	t.once.Do(func() {
		body := t.buf.Bytes()
		t.meta.RespLen = int64(len(body))
		t.meta.RespTruncated = t.truncated
		t.meta.HasResponse = true
		// 响应头在 Record 时已快照（body 未读，头早已确定），这里拼完整报文。
		packet := append(append([]byte{}, t.respHead...), body...)
		t.b.enqueue(job{meta: t.meta, req: t.req, resp: packet, shard: t.shard})
	})
}

// ---- 报文拼装 ----

// buildRequestPacket 按 HTTP/1.1 原始格式重建请求报文。
//
// 头顺序排序而不是按 map 随机序：同一请求两次落盘必须字节一致，否则「同一漏洞
// 导出两次 sha 相同」就无从谈起（D1），排版差异也会让操作员怀疑报文被改过。
func buildRequestPacket(req *http.Request, body []byte) []byte {
	if req == nil {
		return nil
	}
	proto := req.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	target := "/"
	if req.URL != nil {
		target = req.URL.RequestURI()
		if target == "" {
			target = "/"
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\r\n", req.Method, target, proto)
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if host != "" {
		fmt.Fprintf(&b, "Host: %s\r\n", host)
	}
	for _, k := range sortedHeaderKeys(req.Header) {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range req.Header[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	packet := []byte(b.String())
	return append(packet, body...)
}

// buildResponseHead 只建响应头：正文大小未知，等调用方读完再拼。
func buildResponseHead(resp *http.Response) []byte {
	if resp == nil {
		return nil
	}
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	status := resp.Status
	if status == "" {
		status = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\r\n", proto, status)
	for _, k := range sortedHeaderKeys(resp.Header) {
		for _, v := range resp.Header[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

func sortedHeaderKeys(h http.Header) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// requestBody 复制请求正文。GetBody 由 net/http 在 body 可重放时自动设置；
// 没有 GetBody 的流式请求不猜、不读，直接留空（宁可缺正文，也不能把请求吃掉）。
func requestBody(req *http.Request) ([]byte, bool) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, false
	}
	if req.GetBody == nil {
		return nil, false
	}
	rc, err := req.GetBody()
	if err != nil || rc == nil {
		return nil, false
	}
	defer rc.Close()
	buf, err := io.ReadAll(io.LimitReader(rc, maxBody+1))
	if err != nil {
		return nil, false
	}
	if len(buf) > maxBody {
		return buf[:maxBody], true
	}
	return buf, false
}

// redactURL 去掉 URL 里的用户信息与查询值？——不。查询串是参数来源的第一手
// 证据（B6 要从报文里解析参数），去掉就毁了证据。这里只做一件事：去掉
// userinfo（口令不该进磁盘明文）。
func redactURL(u *url.URL) string {
	c := *u
	c.User = nil
	return c.String()
}

func shardName(task int64, session string) string {
	if task > 0 {
		return fmt.Sprintf("task-%d", task)
	}
	return "session-" + sanitizeShard(session)
}

func sanitizeShard(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// ---- 读取与清理 ----

// Entry 是读到的一条缓冲记录（含正文路径，正文按需读取）。
type Entry struct {
	EntryMeta
	Dir string `json:"-"`
}

// List 返回某个任务窗口内的记录（按时间升序），可按 host / path 前缀过滤。
// task<=0 时扫全部任务目录（清理与对账用）。
func (b *Buffer) List(task int64, limit int) ([]Entry, error) {
	if b == nil {
		return nil, nil
	}
	var shards []string
	if task > 0 {
		shards = []string{fmt.Sprintf("task-%d", task)}
	} else {
		ents, err := os.ReadDir(b.root)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, err
		}
		for _, e := range ents {
			if e.IsDir() {
				shards = append(shards, e.Name())
			}
		}
	}
	var out []Entry
	for _, sh := range shards {
		rows, err := readIndex(filepath.Join(b.root, sh, "index.jsonl"))
		if err != nil {
			continue
		}
		for _, m := range rows {
			dir := filepath.Join(b.root, sh, m.ID)
			// 索引是追加写的，清理只删目录不改索引；以目录是否存在为准，
			// 否则「已清理」的条目会一直出现在候选列表里（指向空目录）。
			if _, err := os.Stat(filepath.Join(dir, "meta.json")); err != nil {
				continue
			}
			out = append(out, Entry{EntryMeta: m, Dir: dir})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// readIndex 解析一个分片的索引；坏行跳过而不是整份失败（写盘中断会留半行）。
func readIndex(path string) ([]EntryMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []EntryMeta
	dec := json.NewDecoder(f)
	for {
		var m EntryMeta
		if err := dec.Decode(&m); err != nil {
			if err == io.EOF {
				break
			}
			// 半行/坏行：跳过剩余内容，保留已解析部分。
			break
		}
		if m.ID == "" {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// ReadPacket 读取一条记录的请求或响应原文（kind=request|response）。
func (b *Buffer) ReadPacket(e Entry, kind string) ([]byte, error) {
	name := "request.http"
	if kind == "response" {
		name = "response.http"
	}
	p := filepath.Join(e.Dir, name)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return raw, nil
}

// MarkReferred 把条目标记为「已被提升为证据」，清理时跳过。
func (b *Buffer) MarkReferred(e Entry) error {
	if e.Dir == "" {
		return nil
	}
	if err := os.WriteFile(filepath.Join(e.Dir, ".ref"), []byte(time.Now().Format(time.RFC3339)), 0o600); err != nil {
		return err
	}
	return nil
}

// referred 判断条目是否被引用（存在 .ref 文件）。
func referred(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".ref"))
	return err == nil
}

// ClearTask 在任务结束时清掉它的整个窗口。被引用（.ref）的条目保留——它们
// 已经是漏洞证据的候选，清掉就等于把证据删了。
func (b *Buffer) ClearTask(task int64) error {
	if b == nil || task <= 0 {
		return nil
	}
	return b.clearShard(fmt.Sprintf("task-%d", task), 0)
}

// Sweep 兜底清理：删掉 24h 前创建、且没有任何被引用条目的分片（跨任务残留）。
// 返回删除的分片数。
func (b *Buffer) Sweep(olderThan time.Duration) (int, error) {
	if b == nil {
		return 0, nil
	}
	ents, err := os.ReadDir(b.root)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	cut := time.Now().Add(-olderThan)
	n := 0
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cut) {
			continue
		}
		if err := b.clearShard(e.Name(), 0); err != nil {
			continue
		}
		n++
	}
	return n, nil
}

// clearShard 删除分片里未被引用的条目；分片空了就删目录。
func (b *Buffer) clearShard(shard string, _ int) error {
	dir := filepath.Join(b.root, shard)
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		sub := filepath.Join(dir, e.Name())
		if referred(sub) {
			continue
		}
		if err := os.RemoveAll(sub); err != nil {
			return err
		}
	}
	rest, _ := os.ReadDir(dir)
	for _, e := range rest {
		if e.IsDir() {
			return nil // 还有被引用的条目，窗口保留
		}
	}
	// 没有条目了：连索引一起删，下次写入重建。
	return os.RemoveAll(dir)
}
