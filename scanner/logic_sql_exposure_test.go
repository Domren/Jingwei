package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 2026-12-31 补充口径回归：
// 运行日志出现 SQL 语句/表名 → 先标注敏感信息，再顺线索测 SQL 注入；
// 测出注入报 sql_injection（high），测不出只标 sql_statement_exposure（low）。

func TestSQLExposureEvidence_ExtractsTableAndStatement(t *testing.T) {
	body := "[2026-12-28 03:11:02 ERROR] SQLSTATE[42S02]: Base table not found\n" +
		"SELECT uid, name FROM t_admin WHERE id=1\nTable 'shop.t_order' doesn't exist"
	tables, queries, ok := SQLExposureEvidence(body)
	if !ok {
		t.Fatal("含 SQL 语句的日志应被识别")
	}
	joined := strings.Join(tables, ",")
	for _, want := range []string{"t_admin", "t_order"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("未提取到表名 %s，实际：%v", want, tables)
		}
	}
	if len(queries) == 0 || !strings.Contains(strings.ToUpper(queries[0]), "SELECT") {
		t.Fatalf("未提取到 SQL 语句片段：%v", queries)
	}
	// 普通 JSON 响应不应命中。
	if _, _, ok := SQLExposureEvidence(`{"code":0,"msg":"ok","data":[]}`); ok {
		t.Fatal("普通 JSON 响应不应被识别为 SQL 语句暴露")
	}
}

func TestRuntimeLog_SQLOnly_AnnotatedAsSensitive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/data/mysql_error_trace.inc" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("[2026-12-28 10:11:02 ERROR] SQLSTATE[42S02]: Table 'shop.t_order' doesn't exist\n" +
				"SELECT id, order_no FROM t_order WHERE user_id=42\n"))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 1 {
		t.Fatalf("含 SQL 语句的运行日志应产出 1 条敏感信息标注，实得 %d 条：%+v", len(got), got)
	}
	f := got[0]
	if f.Kind != LogicSQLExposureNote || f.Severity != "low" {
		t.Fatalf("应为 low 级敏感信息标注，实得 kind=%s severity=%s", f.Kind, f.Severity)
	}
	if !strings.Contains(f.Detail, "t_order") || !strings.Contains(f.Detail, "敏感信息") {
		t.Fatalf("标注应包含表名与敏感信息说明，实际：%s", f.Detail)
	}
}

func TestRuntimeLog_SQLLogWithInjectableLink_SQLInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/data/mysql_error_trace.inc":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("[2026-12-28 10:11:02 ERROR] SQLSTATE[42000]: SELECT * FROM t_user WHERE id=1\n" +
				"request: GET /api/user.php?id=1\n"))
		case "/api/user.php":
			if strings.Contains(r.URL.Query().Get("id"), "'") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"))
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":1,"name":"tom"}]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 1 {
		t.Fatalf("应产出 1 条 SQL 注入发现，实得 %d 条：%+v", len(got), got)
	}
	f := got[0]
	if f.Kind != LogicSQLInjection || f.Severity != "high" {
		t.Fatalf("应为 high 级 SQL 注入，实得 kind=%s severity=%s", f.Kind, f.Severity)
	}
	if f.Method != "GET" || !strings.Contains(f.URL, "/api/user.php") {
		t.Fatalf("注入应定位到 /api/user.php，实际 %s %s", f.Method, f.URL)
	}
	if !strings.Contains(f.Detail, "id") || !strings.Contains(f.Detail, "报错") {
		t.Fatalf("SQL 注入详情应说明参数与证据，实际：%s", f.Detail)
	}
}

func TestRuntimeLog_SQLLogWithTimeBlindLink_SQLInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/data/mysql_error_trace.inc":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("[2026-12-28 10:11:02 ERROR] SELECT id FROM t_item WHERE id=1\nrequest: GET /api/item.php?id=1\n"))
		case "/api/item.php":
			if strings.Contains(strings.ToUpper(r.URL.Query().Get("id")), "SLEEP(") {
				time.Sleep(1900 * time.Millisecond)
			}
			_, _ = w.Write([]byte(`{"data":[]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	client := newDeepClientForTest(t)
	got := ProbeRuntimeLog(context.Background(), client, srv.URL, LogicOptions{Timeout: 5 * time.Second})
	if len(got) != 1 || got[0].Kind != LogicSQLInjection {
		t.Fatalf("应通过时间盲注确认 SQL 注入，实得：%+v", got)
	}
	if !strings.Contains(got[0].Detail, "时间盲注") {
		t.Fatalf("详情应标注时间盲注，实际：%s", got[0].Detail)
	}
}
