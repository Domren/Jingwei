package httpc

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func textResp(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func TestWrapIsIdempotent(t *testing.T) {
	base := rtFunc(func(*http.Request) (*http.Response, error) { return textResp(200, "ok"), nil })
	once := Wrap(base)
	twice := Wrap(once)
	if once != twice {
		t.Fatalf("重复 Wrap 应返回同一层，避免同一请求被记录多次")
	}
}

func TestWrapNilFallsBackToDefault(t *testing.T) {
	got := Wrap(nil)
	tr, ok := got.(*transport)
	if !ok {
		t.Fatalf("nil 应被包成 transport，得到 %T", got)
	}
	if tr.base != http.DefaultTransport {
		t.Fatalf("nil 应回落到 http.DefaultTransport")
	}
}

func TestPanicBecomesError(t *testing.T) {
	c := &http.Client{Transport: Wrap(rtFunc(func(*http.Request) (*http.Response, error) {
		panic("boom")
	}))}
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	resp, err := c.Do(req)
	if resp != nil {
		t.Fatalf("panic 后不应返回响应")
	}
	if err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("panic 应转成 error，得到 %v", err)
	}
}

func TestRecorderReceivesRoundTrip(t *testing.T) {
	var calls int32
	SetRecorder(recorderFunc(func(*http.Request, *http.Response, error) {
		atomic.AddInt32(&calls, 1)
	}))
	t.Cleanup(func() { SetRecorder(nil) })

	c := &http.Client{Transport: Wrap(rtFunc(func(*http.Request) (*http.Response, error) {
		return textResp(204, ""), nil
	}))}
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	if _, err := c.Do(req); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("记录器应被调用 1 次，实际 %d", n)
	}
}

func TestRecorderSeesError(t *testing.T) {
	var gotErr error
	SetRecorder(recorderFunc(func(_ *http.Request, _ *http.Response, err error) {
		gotErr = err
	}))
	t.Cleanup(func() { SetRecorder(nil) })

	wantErr := errors.New("dial fail")
	c := &http.Client{Transport: Wrap(rtFunc(func(*http.Request) (*http.Response, error) {
		return nil, wantErr
	}))}
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	if _, err := c.Do(req); !errors.Is(err, wantErr) {
		t.Fatalf("应原样返回底层错误，得到 %v", err)
	}
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("记录器应收到底层错误，得到 %v", gotErr)
	}
}

func TestWrapClientMutatesInPlace(t *testing.T) {
	c := &http.Client{}
	got := WrapClient(c)
	if got != c {
		t.Fatalf("WrapClient 应返回同一个 client")
	}
	if _, ok := c.Transport.(*transport); !ok {
		t.Fatalf("Transport 应被包装，得到 %T", c.Transport)
	}
	// 二次调用不应叠加
	WrapClient(c)
	if _, ok := c.Transport.(*transport); !ok {
		t.Fatalf("二次包装后仍是 transport")
	}
}

type recorderFunc func(*http.Request, *http.Response, error)

func (f recorderFunc) Record(r *http.Request, resp *http.Response, err error) { f(r, resp, err) }
