// Package httpc 是全平台 HTTP 客户端的统一出口。
//
// 为什么要统一：如果每个模块各自 `&http.Client{}`，那么"哪些请求被记录、哪些
// 发现能拿到原始报文"就取决于谁写的代码——这是证据链断裂的根源（漏扫命中却
// 没有 POC 报文，报告只能写结论）。统一到一层之后，加记录、加限流、加审计都
// 只改这一个地方。
//
// 本阶段（A4）只做两件事：**纯透传**与**兜住 panic**。不记录、不改写、不重试，
// 因此与改造前行为完全一致——重构与新功能必须分开验证，否则出问题说不清是谁的错。
//
// 一个必须写明的限制：不能通过替换 http.DefaultTransport 来实现全局覆盖。代码里
// 有三处对它做 `.(*http.Transport)` 类型断言（agent/provider.go 直接断言，无 ok
// 检查），换成包装类型会直接 panic。因此采用显式接入：client 的 Transport 字段
// 用 Wrap 包一层，或用 WrapClient 原地包装。
package httpc

import (
	"context"
	"fmt"
	"net/http"
	"sync"
)

// Run 标识一次请求属于哪个任务（或哪个对话会话）。
//
// 为什么把归属放在 ctx 而不是 Record 的参数里：Record 拿到的是 *http.Request，
// 而请求从发起处一路带下来的 ctx 是唯一能证明「谁发的」的东西。任务 ID 写进
// 出口目录名，就回答了「这条请求是不是本次任务产生的」——判定漏洞时最需要的
// 恰恰是这个归属，代理索引给不了。
type Run struct {
	TaskID    int64
	SessionID string
}

type runKey struct{}

// WithRun 给 ctx 附加请求归属。
func WithRun(ctx context.Context, r Run) context.Context {
	return context.WithValue(ctx, runKey{}, r)
}

// TaskOf 读取 ctx 里的归属（无归属返回零值）。
func TaskOf(ctx context.Context) (taskID int64, sessionID string) {
	if ctx == nil {
		return 0, ""
	}
	if r, ok := ctx.Value(runKey{}).(Run); ok {
		return r.TaskID, r.SessionID
	}
	return 0, ""
}

// Recorder 拿到一次完整往返（含失败）的通知。
//
// 实现方必须**尽快返回且绝不阻塞**：它跑在每个请求的返回路径上，一旦它慢，
// 全局请求都慢。B 阶段接入任务窗口缓冲时，实现内部是投递到带缓冲的通道，
// 满了就丢记录——丢记录可以，拖慢请求不行。
type Recorder interface {
	Record(req *http.Request, resp *http.Response, err error)
}

var (
	recMu    sync.RWMutex
	recorder Recorder
)

// SetRecorder 注册全局记录器。传 nil 表示关闭记录（A4 及之前保持 nil）。
func SetRecorder(r Recorder) {
	recMu.Lock()
	defer recMu.Unlock()
	recorder = r
}

func currentRecorder() Recorder {
	recMu.RLock()
	defer recMu.RUnlock()
	return recorder
}

// transport 是统一出口的实际实现：透传 + panic 兜底 + 记录回调。
type transport struct {
	base http.RoundTripper
}

// Wrap 把任意 RoundTripper 包成统一出口；nil 表示使用 http.DefaultTransport
// （与 http.Client 的 nil 语义一致）。
//
// 幂等：已经包过的直接返回，避免多层嵌套导致同一次请求被记录多次。
func Wrap(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	if _, ok := rt.(*transport); ok {
		return rt
	}
	return &transport{base: rt}
}

// WrapClient 原地把 client 的 Transport 换成统一出口，返回同一个 client。
// 用于不方便改字段写法的复合字面量（多行结构、条件构造等）。
func WrapClient(c *http.Client) *http.Client {
	if c == nil {
		return c
	}
	c.Transport = Wrap(c.Transport)
	return c
}

// RoundTrip 实现 http.RoundTripper。
//
// panic 兜底的意义：这一层是所有请求的必经之路，任何一处 panic 都不该把整个
// 任务（或整个进程）带下去。转成 error 后由调用方的正常错误分支处理。
func (t *transport) RoundTrip(req *http.Request) (resp *http.Response, err error) {
	defer func() {
		if r := recover(); r != nil {
			resp = nil
			err = fmt.Errorf("httpc: transport panic: %v", r)
		}
	}()

	resp, err = t.base.RoundTrip(req)

	// 记录在返回路径上做：此时请求已发出、响应已拿到，调用方还没读 body。
	// 实现方负责在自己的 goroutine 里读 body（B 阶段通过 tee 复制），
	// 不能在这里同步消费 resp.Body。
	if rec := currentRecorder(); rec != nil {
		rec.Record(req, resp, err)
	}
	return resp, err
}
