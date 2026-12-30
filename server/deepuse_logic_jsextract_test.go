package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/scanner"
)

func TestExtractJSLogicEndpoints(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!DOCTYPE html><html><head><title>App</title></head><body>
<script>var direct = "/api/config/get";</script>
<script src="/static/app.js"></script>
</body></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		io.WriteString(w, `
const api = axios.create({ baseURL: "/api" });
function loadUser(id) { return api.get("/user/detail/" + id); }
function loadOrder(oid) { return api.get(`+"`/order/${oid}/detail`"+`); }
function removeUser(id) { return api.post("/user/delete" + id); }
function updateUser(id) { return api.post("/user/update/" + id); }
var sign = "k9secretvalue";
var token = "tk-abc-123456";
`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := scanner.NewDeepClientWithProxy(5*time.Second, "")
	eps, auth, hard := extractJSLogicEndpoints(context.Background(), client, srv.URL+"/")

	got := map[string]bool{}
	for _, e := range eps {
		got[e.URL] = true
		if e.Method != "GET" {
			t.Fatalf("unexpected method %q for %s", e.Method, e.URL)
		}
	}
	want := []string{
		srv.URL + "/api/config/get",
		srv.URL + "/api/user/detail/{id}",
		srv.URL + "/api/order/{id}/detail",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing extracted endpoint %s (got %v)", w, got)
		}
	}
	for u := range got {
		if strings.Contains(strings.ToLower(u), "delete") {
			t.Errorf("delete path must be filtered out: %s", u)
		}
	}
	if len(eps) == 0 {
		t.Fatal("no endpoints extracted")
	}
	hasAuth := map[string]bool{}
	for _, a := range auth {
		hasAuth[a] = true
	}
	if !hasAuth["sign"] {
		t.Errorf("expected auth param sign, got %v", auth)
	}
	if hard["sign"] != "k9secretvalue" {
		t.Errorf("expected hardcoded sign value, got %v", hard)
	}
}
