package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 会话接线集成验证：登录取高权/低权会话 → 附到端点测 IDOR / 垂直越权。
func TestSessionWiring_IDORAndVertical(t *testing.T) {
	t.Skip("越权类探测器已按要求停用：判定需高低权会话基线，批量任务不提供该参数，原理上无法成立（生产核验 52 条全部不成立）")
	mux := http.NewServeMux()
	// 任意用户登录：无凭据即下发会话
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "" {
			id = "1"
		}
		http.SetCookie(w, &http.Cookie{Name: "LABSESSION", Value: "sess-" + id})
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"id":%s,"username":"user%s"}`, id, id)
	})
	// 低权会话端点
	mux.HandleFunc("/lowpriv", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "LABSESSION", Value: "sess-low"})
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"role":"user"}`))
	})
	// 水平越权：带会话才能进，改 id 拿他人数据
	mux.HandleFunc("/api/record", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if c, _ := r.Cookie("LABSESSION"); c == nil || c.Value == "" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized","msg":"请先登录"}`))
			return
		}
		id := r.URL.Query().Get("id")
		if id == "" {
			id = "2"
		}
		fmt.Fprintf(w, `{"id":%s,"username":"user%s","records":[{"id":%s,"amount":%s00,"item":"订单"}]}`, id, id, id, id)
	})
	// 垂直越权：管理端点低权会话也能进
	mux.HandleFunc("/api/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if c, _ := r.Cookie("LABSESSION"); c == nil || c.Value == "" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized","msg":"请先登录"}`))
			return
		}
		w.Write([]byte(`{"id":0,"username":"admin","total":40,"revenue":99999,"管理后台":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	opts := LogicOptions{Timeout: 5 * time.Second}
	client := NewDeepClientWithProxy(opts.Timeout, "")
	high, low := AcquireLogicSessions(context.Background(), client, srv.URL, []string{srv.URL + "/login"}, opts)
	if high == "" {
		t.Fatalf("未取得高权会话")
	}
	if low == "" {
		t.Fatalf("未取得低权会话")
	}
	if !strings.Contains(high, "LABSESSION=sess-1") {
		t.Fatalf("高权会话异常：%s", high)
	}
	if !strings.Contains(low, "sess-low") {
		t.Fatalf("低权会话异常：%s", low)
	}

	eps := []LogicEndpoint{
		{URL: srv.URL + "/api/record?id=2", Method: "GET"},
		{URL: srv.URL + "/api/admin", Method: "GET"},
	}
	opts.HighPrivCookie = high
	opts.LowPrivCookie = low
	fs := LogicProbe(context.Background(), eps, opts)
	if !hasKind(fs, LogicIDOR) {
		t.Fatalf("水平越权 IDOR 未检出：%+v", fs)
	}
	if !hasKind(fs, LogicVertical) {
		t.Fatalf("垂直越权未检出：%+v", fs)
	}
}
