package trafficbuf

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/internal/httpc"
)

// 任务窗口缓冲的三条纪律，逐条验证：按任务分目录、正文可读、清理只收未引用。

func newBuf(t *testing.T) *Buffer {
	t.Helper()
	b, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rec(t *testing.T, b *Buffer, task int64, method, url, reqBody, respBody string) {
	t.Helper()
	ctx := httpc.WithRun(context.Background(), httpc.Run{TaskID: task})
	var body io.Reader
	if reqBody != "" {
		body = strings.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	resp := &http.Response{
		StatusCode:    200,
		Body:          io.NopCloser(strings.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
	}
	b.Record(req, resp, nil)
	// 调用方读完正文（模拟真实使用），落盘发生在读完/关闭时。
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBufferRecordsPerTask(t *testing.T) {
	b := newBuf(t)
	rec(t, b, 7, "POST", "http://target.local/admin/upload?dir=file", "a=1", "HTTP/1.1 200 OK\r\n\r\nok")
	rec(t, b, 7, "GET", "http://target.local/index.php", "", "<html>")
	rec(t, b, 8, "GET", "http://other.local/x", "", "y")

	if err := b.Close(); err != nil {
		t.Fatal(err) // Close 同时把队列写盘完
	}

	got, err := b.List(7, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("任务 7 应有 2 条记录，got %d", len(got))
	}
	if got[0].Method != "POST" || !strings.Contains(got[0].URL, "dir=file") {
		t.Fatalf("元数据不完整: %+v", got[0])
	}
	req, err := b.ReadPacket(got[0], "request")
	if err != nil {
		t.Fatal(err)
	}
	// 落盘的是完整报文：请求行 + Host + 空行 + 正文，才能直接当证据快照重放。
	text := string(req)
	if !strings.Contains(text, "POST /admin/upload?dir=file HTTP/1.1") || !strings.Contains(text, "Host: target.local") {
		t.Fatalf("请求报文不完整: %q", text)
	}
	if !strings.HasSuffix(text, "a=1") {
		t.Fatalf("请求正文丢失: %q", text)
	}
	resp, err := b.ReadPacket(got[0], "response")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "200 OK") {
		t.Fatalf("响应正文丢失: %q", resp)
	}
	// 跨任务互不干扰：任务 8 只有自己那条。
	other, err := b.List(8, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[0].Host != "other.local" {
		t.Fatalf("任务 8 窗口串了: %+v", other)
	}
}

func TestBufferClearTaskKeepsReferred(t *testing.T) {
	b := newBuf(t)
	rec(t, b, 11, "GET", "http://t.local/a", "", "A")
	rec(t, b, 11, "GET", "http://t.local/b", "", "B")
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := b.List(11, 0)
	if err != nil || len(entries) != 2 {
		t.Fatalf("准备失败: %v %d", err, len(entries))
	}
	// 第二条被提升为证据（例如已绑定到漏洞）。
	if err := b.MarkReferred(entries[1]); err != nil {
		t.Fatal(err)
	}
	if err := b.ClearTask(11); err != nil {
		t.Fatal(err)
	}
	left, err := b.List(11, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 {
		t.Fatalf("清理后应只剩被引用的一条，got %d", len(left))
	}
	if !referred(left[0].Dir) {
		t.Fatalf("保留的必须是被引用条目")
	}
	if _, err := b.ReadPacket(left[0], "response"); err != nil {
		t.Fatalf("保留条目正文应可读: %v", err)
	}
}

// 无归属的请求不落盘：模型调用自己的 API 不该进任务窗口。
func TestBufferSkipsUnattributed(t *testing.T) {
	b := newBuf(t)
	req, _ := http.NewRequest("GET", "http://api.llm.local/v1/chat", nil)
	b.Record(req, &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("x"))}, nil)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if all, _ := b.List(0, 0); len(all) != 0 {
		t.Fatalf("无归属请求不应记录，got %d", len(all))
	}
}

// Sweep 兜底：过期窗口清掉，新窗口不动。
func TestBufferSweepOldWindows(t *testing.T) {
	b := newBuf(t)
	rec(t, b, 21, "GET", "http://t.local/a", "", "A")
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	// 负时长的「过期线」把全部窗口都算作旧（不依赖文件 mtime，测试稳定）。
	n, err := b.Sweep(-time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("应回收 1 个过期窗口，got %d", n)
	}
	if all, _ := b.List(21, 0); len(all) != 0 {
		t.Fatalf("过期窗口应已删除，剩 %d", len(all))
	}
}
