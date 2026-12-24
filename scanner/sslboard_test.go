package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// SSLBoard 树解析：递归收集所有 hostname，过滤外部域与通配符。
func TestFetchSSLBoardNamesParsesTree(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domain") != "example.com" {
			t.Errorf("bad domain param: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"domain": "example.com", "format": "tree",
			"root": map[string]any{
				"hostname": "example.com", "hostname_count": 4,
				"children": []map[string]any{
					{"hostname": "api.example.com", "hostname_count": 2, "children": []map[string]any{
						{"hostname": "v1.api.example.com", "children": []map[string]any{}},
					}},
					{"hostname": "*.example.com", "children": []map[string]any{}},
					{"hostname": "leaked.other.org", "children": []map[string]any{}},
				},
			},
		})
	}))
	defer srv.Close()
	old := sslboardBaseURL
	sslboardBaseURL = srv.URL
	t.Cleanup(func() { sslboardBaseURL = old })

	names, err := fetchSSLBoardNames(context.Background(), SubdomainOptions{}, []string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(names, ",")
	// 根域、api、v1.api 保留；通配符与外部域过滤
	want := "example.com,api.example.com,v1.api.example.com"
	if got != want {
		t.Fatalf("sslboard names = %q, want %q", got, want)
	}
}

// 三级 fallback：crt.sh 与 certspotter 都挂时，SSLBoard 兜底拿到子域。
func TestCTFallbackToSSLBoard(t *testing.T) {
	crtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "429", http.StatusTooManyRequests)
	}))
	defer crtSrv.Close()
	oldCrt := crtshBaseURL
	crtshBaseURL = crtSrv.URL
	t.Cleanup(func() { crtshBaseURL = oldCrt })

	csSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "429", http.StatusTooManyRequests)
	}))
	defer csSrv.Close()
	oldCs := certspotterBaseURL
	certspotterBaseURL = csSrv.URL
	t.Cleanup(func() { certspotterBaseURL = oldCs })

	sbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"root": map[string]any{
				"hostname": "example.com",
				"children": []map[string]any{{"hostname": "last-resort.example.com", "children": []map[string]any{}}},
			},
		})
	}))
	defer sbSrv.Close()
	oldSb := sslboardBaseURL
	sslboardBaseURL = sbSrv.URL
	t.Cleanup(func() { sslboardBaseURL = oldSb })

	res := newFakeResolver()
	res.answer("last-resort.example.com", "1.2.3.4")
	res.answer("example.com", "1.2.3.5")
	out, err := EnumerateSubdomains(context.Background(), []string{"example.com"}, SubdomainOptions{
		Words: []string{"zzz-nonexistent"}, Sources: []string{"crtsh", "certspotter", "sslboard"},
		Resolver: res, HTTPClient: crtSrv.Client(), MaxQueries: 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !out.PublicOn || out.PublicNames == 0 {
		t.Fatalf("前两源挂了但 sslboard 应兜底: %+v", out)
	}
	if _, ok := findingByName(out, "last-resort.example.com"); !ok {
		t.Fatalf("sslboard 兜底名字未进入发现: %v", namesOf(out))
	}
	if out.PublicErrors != 2 {
		t.Fatalf("应记 2 次失败(crtsh+certspotter)，得到 %d", out.PublicErrors)
	}
	t.Log("三级 fallback 验证通过：crt.sh 与 certspotter 都 429 时 sslboard 兜底成功")
}
