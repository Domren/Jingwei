package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// certspotter CT 源解析：dns_names 多维数组、外部域过滤、通配符处理。
func TestFetchCertspotterNamesParsesAndFilters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("domain") != "example.com" || q.Get("include_subdomains") != "true" {
			t.Errorf("bad query: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode([]certspotterEntry{
			{DNSNames: []string{"api.example.com", "db.example.com"}},
			{DNSNames: []string{"*.example.com", "leaked.other.org", "www.example.com"}},
		})
	}))
	defer srv.Close()
	old := certspotterBaseURL
	certspotterBaseURL = srv.URL
	t.Cleanup(func() { certspotterBaseURL = old })

	names, err := fetchCertspotterNames(context.Background(), SubdomainOptions{}, []string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(names, ",")
	// 通配符 *.example.com 归一化成根域 example.com（合理候选），外部域被过滤
	want := "api.example.com,db.example.com,example.com,www.example.com"
	if got != want {
		t.Fatalf("certspotter names = %q, want %q", got, want)
	}
}

// crt.sh 挂掉时 fallback 到 certspotter：这一轮仍拿到 CT 名字。
func TestCTFallbackCrtshDownCertspotterWorks(t *testing.T) {
	// crt.sh 注入成 502
	crtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer crtSrv.Close()
	oldCrt := crtshBaseURL
	crtshBaseURL = crtSrv.URL
	t.Cleanup(func() { crtshBaseURL = oldCrt })

	// certspotter 正常返回
	csSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]certspotterEntry{{DNSNames: []string{"fallback.example.com"}}})
	}))
	defer csSrv.Close()
	oldCs := certspotterBaseURL
	certspotterBaseURL = csSrv.URL
	t.Cleanup(func() { certspotterBaseURL = oldCs })

	res := newFakeResolver()
	res.answer("fallback.example.com", "1.2.3.4")
	res.answer("example.com", "1.2.3.5")
	out, err := EnumerateSubdomains(context.Background(), []string{"example.com"}, SubdomainOptions{
		Words:    []string{"zzz-nonexistent-prefix"},
		Sources:  []string{"crtsh", "certspotter"},
		Resolver: res, HTTPClient: crtSrv.Client(), MaxQueries: 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !out.PublicOn || out.PublicNames == 0 {
		t.Fatalf("crt.sh 挂了但 certspotter 应拿到 CT 名字: %+v", out)
	}
	if _, ok := findingByName(out, "fallback.example.com"); !ok {
		t.Fatalf("fallback 名字未进入发现: %v", namesOf(out))
	}
	if out.PublicErrors != 1 {
		t.Fatalf("应记 1 次 crt.sh 失败，得到 %d", out.PublicErrors)
	}
	t.Logf("fallback 验证通过：crt.sh 502 时 certspotter 拿到 %d 个名字", out.PublicNames)
}
