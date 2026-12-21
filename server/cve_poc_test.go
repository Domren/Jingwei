package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/Domren/jingwei/pocparse"
)

func nvdItemFixture(score float64, vector string) nvdItem {
	var it nvdItem
	it.CVE.ID = "CVE-2026-12345"
	it.CVE.Published = "2026-01-02T00:00:00.000"
	it.CVE.Descriptions = []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	}{{Lang: "en", Value: "test vuln"}}
	it.CVE.References = []struct {
		URL string `json:"url"`
	}{{URL: "https://example.com/a"}}
	m := nvdMetric{}
	m.CVSSData.BaseScore = score
	m.CVSSData.BaseSeverity = "HIGH"
	m.CVSSData.VectorString = vector
	it.CVE.Metrics = map[string][]nvdMetric{"cvssMetricV31": {m}}
	return it
}

func TestCvePocItemToIntelTarget(t *testing.T) {
	s := &Server{}
	cfg := cvePocSettings{MinCVSS: 7.0, RequireNoAuth: true, RequireNetwork: true}
	it := s.cvePocItemToIntel(nvdItemFixture(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), cfg)
	if it == nil {
		t.Fatal("应当入库")
	}
	if !it.IsTarget {
		t.Fatalf("高危+AC:L+PR:N+AV:N 应判为目标，实际 %+v", it)
	}
	if it.AttackComplexity != "L" || it.AuthRequired != "N" || it.AttackVector != "N" {
		t.Fatalf("向量解析错误: %+v", it)
	}
	if it.Priority < 98 {
		t.Fatalf("优先级应含 CVSS 权重，实际 %d", it.Priority)
	}
}

func TestCvePocItemToIntelNotTarget(t *testing.T) {
	s := &Server{}
	cfg := cvePocSettings{MinCVSS: 7.0, RequireNoAuth: true, RequireNetwork: true}
	cases := []struct {
		name  string
		score float64
		vec   string
	}{
		{"低危", 5.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"},
		{"高利用难度", 9.0, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		{"需认证", 9.0, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
		{"非网络", 9.0, "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	}
	for _, c := range cases {
		if it := s.cvePocItemToIntel(nvdItemFixture(c.score, c.vec), cfg); it != nil && it.IsTarget {
			t.Fatalf("%s 不应判为目标", c.name)
		}
	}
}

func TestCvePocItemToIntelNoScore(t *testing.T) {
	s := &Server{}
	var it nvdItem
	it.CVE.ID = "CVE-2026-1"
	if got := s.cvePocItemToIntel(it, cvePocSettings{MinCVSS: 7}); got != nil {
		t.Fatalf("无评分不应入库，实际 %+v", got)
	}
}

const xraySample = `name: poc-yaml-demo-rce
transport: http
rules:
    r0:
        request:
            method: POST
            path: /api/v1/login
            headers:
                Content-Type: application/json
            body: |
                {"user":"admin"}
        expression: response.status == 200 && response.body.bcontains(b"token")
expression: r0()
detail:
    author: tester
    links:
        - https://example.com/poc
`

func TestCvePocFromXray(t *testing.T) {
	out, ok := cvePocFromXray([]byte(xraySample), "CVE-2026-12345")
	if !ok {
		t.Fatal("应当转换成功")
	}
	tpl, err := pocparse.Parse(out, "fallback")
	if err != nil {
		t.Fatalf("转换结果必须是合法 nuclei 模板: %v", err)
	}
	if tpl.Protocol == "" || !strings.Contains(string(out), "{{BaseURL}}") {
		t.Fatalf("模板不完整: %s", string(out))
	}
}

const afrogSample = `id: demo-afrog
info:
  name: Demo Afrog RCE
  author: tester
  severity: critical
  reference:
    - https://example.com/a
rules:
  - method: GET
    path: /admin/config
    expression: response.status == 200 && response.body.bcontains(b"password")
`

func TestCvePocFromAfrog(t *testing.T) {
	out, ok := cvePocFromAfrog([]byte(afrogSample), "CVE-2026-12345")
	if !ok {
		t.Fatal("应当转换成功")
	}
	if _, err := pocparse.Parse(out, "fallback"); err != nil {
		t.Fatalf("转换结果必须是合法 nuclei 模板: %v", err)
	}
}

const mdSample = "# 用友 OA SQL 注入\n\n## fofa\n```\nbody=\"yonyou-oa\"\n```\n\n## poc\n```http\nPOST /api/x HTTP/1.1\nHost: target\nContent-Type: application/json\n\n{\"a\":1}\n```\n"

func TestCvePocFromMarkdown(t *testing.T) {
	out := cvePocFromMarkdown([]byte(mdSample), "CVE-2026-12345")
	if len(out) != 1 {
		t.Fatalf("应当产出 1 个模板，实际 %d", len(out))
	}
	if out[0].Weak {
		t.Fatal("带 fofa 关键字的模板不应标记为弱判据")
	}
	if _, err := pocparse.Parse(out[0].Content, "fallback"); err != nil {
		t.Fatalf("模板非法: %v", err)
	}
	if !strings.Contains(string(out[0].Content), "yonyou-oa") {
		t.Fatalf("应当带上 fofa 关键字判据: %s", string(out[0].Content))
	}
	if !strings.Contains(string(out[0].Content), "Host: {{Hostname}}") {
		t.Fatal("Host 必须替换为 {{Hostname}}")
	}
}

func TestCvePocFromMarkdownWithoutHints(t *testing.T) {
	md := "# 无判据\n\n## poc\n```\nGET /a HTTP/1.1\nHost: target\n```\n"
	out := cvePocFromMarkdown([]byte(md), "CVE-2026-1")
	if len(out) != 1 {
		t.Fatalf("只有状态码判据的模板应保留为「弱判据」，实际 %d 个", len(out))
	}
	if !out[0].Weak {
		t.Fatal("没有关键字判据时必须标记 Weak（入库但默认停用）")
	}
	if _, err := pocparse.Parse(out[0].Content, "fallback"); err != nil {
		t.Fatalf("模板非法: %v", err)
	}
}

func TestCvePocDisplayMetadata(t *testing.T) {
	for _, name := range []string{"poc", "exploit", "<p align=\"center\">", "check-version"} {
		if got := cvePocName(name, " cve-2026-12345 "); got != "CVE-2026-12345" {
			t.Fatalf("placeholder %q became %q", name, got)
		}
	}
	if got := cvePocName("Readable title", "CVE-2026-12345"); got != "CVE-2026-12345 · Readable title" {
		t.Fatalf("readable title lost: %q", got)
	}
	tags := cvePocCleanTags([]string{" cve-poc ", "CVE-POC", "CVE-2026-12345", "cve202612345", "http", "HTTP", ""}, "CVE-2026-12345")
	if strings.Join(tags, ",") != "cve-poc,http" {
		t.Fatalf("tags were not deduplicated: %v", tags)
	}
}

func TestCvePocIDIsASCII(t *testing.T) {
	id := cvePocID("CVE-2026-12345", "seed")
	if strings.ToLower(id) != id || !strings.HasPrefix(id, "cve-2026-12345-") {
		t.Fatalf("id 应为小写 ASCII 且带前缀: %s", id)
	}
	if strings.HasPrefix(id, "cve-cve-") {
		t.Fatalf("id 不应出现双 cve 前缀: %s", id)
	}
}

// 采集器误标回归：搜索失败（限流/DNS/超时）时不能标 none，那是「确认查过且没有」的语义。
// 一旦误标，这个 CVE 在冷却期内不会再进队列，而网络问题恢复后也不会被重试。
func TestCvePocShouldMarkNone(t *testing.T) {
	cases := []struct {
		name  string
		repos []string
		err   error
		want  bool
	}{
		{"搜索成功且无仓库", nil, nil, true},
		{"搜索成功有仓库", []string{"a/b"}, nil, false},
		{"限流失败", nil, errors.New("GitHub 限流"), false},
		{"DNS 失败", nil, errors.New("dial tcp: lookup: no such host"), false},
		{"超时但有部分结果", []string{"a/b"}, errors.New("context deadline exceeded"), false},
	}
	for _, c := range cases {
		if got := cvePocShouldMarkNone(c.repos, c.err); got != c.want {
			t.Fatalf("%s: 得到 %v，期望 %v", c.name, got, c.want)
		}
	}
}
