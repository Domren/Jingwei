package server

import (
	"strings"
	"testing"

	"github.com/Domren/jingwei/pocparse"
)

// nuclei 形状校验：挡掉 docker-compose / workflow / 配置类 YAML，
// 这类文件原来会被当成模板丢给解析器（云端实测 120 个候选 100% 解析失败）。
func TestCvePocLooksLikeNuclei(t *testing.T) {
	nuclei := []byte("id: demo\ninfo:\n  name: demo\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    matchers:\n      - type: status\n        status:\n          - 200\n")
	if !cvePocLooksLikeNuclei(nuclei) {
		t.Fatal("合法 nuclei 模板应通过")
	}
	compose := []byte("version: '3'\nservices:\n  web:\n    image: nginx\n")
	if cvePocLooksLikeNuclei(compose) {
		t.Fatal("docker-compose 不应通过")
	}
	workflow := []byte("name: ci\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n")
	if cvePocLooksLikeNuclei(workflow) {
		t.Fatal("GitHub workflow 不应通过")
	}
	noName := []byte("id: x\ninfo:\n  severity: high\nhttp:\n  - method: GET\n    path: [\"/\"]\n")
	if cvePocLooksLikeNuclei(noName) {
		t.Fatal("缺 info.name 不应通过")
	}
	noProto := []byte("id: x\ninfo:\n  name: x\n  severity: high\n")
	if cvePocLooksLikeNuclei(noProto) {
		t.Fatal("没有协议根键不应通过")
	}
}

func TestCvePocRelevantPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"repo/CVE-2026-12345.yaml", true},
		{"repo/cve_2026_12345_poc.py", true},
		{"repo/exploit-2026-12345.sh", true},
		{"repo/other-cve-2021-44228.yaml", false},
		{"repo/README.md", false},
	}
	for _, c := range cases {
		if got := cvePocRelevantPath(c.path, "CVE-2026-12345"); got != c.want {
			t.Fatalf("%s 期望 %v 实际 %v", c.path, c.want, got)
		}
	}
}

func TestCvePocContentMentions(t *testing.T) {
	if !cvePocContentMentions([]byte("# CVE-2026-12345 复现\n"), "CVE-2026-12345") {
		t.Fatal("内容提到 CVE 应算相关")
	}
	if !cvePocContentMentions([]byte("poc for cve_2026_12345"), "CVE-2026-12345") {
		t.Fatal("下划线写法应算相关")
	}
	if !cvePocContentMentions([]byte("exploit 2026-12345 rce"), "CVE-2026-12345") {
		t.Fatal("只写编号数字段也应算相关")
	}
	if cvePocContentMentions([]byte("CVE-2021-44228 log4j"), "CVE-2026-12345") {
		t.Fatal("别的 CVE 不应算相关")
	}
}

func TestCvePocCandidatesForPicksConverter(t *testing.T) {
	compose := []byte("version: '3'\nservices:\n  web:\n    image: nginx\n")
	cands, notNuclei := cvePocCandidatesFor("docker-compose.yml", compose, "CVE-2026-1")
	if len(cands) != 0 || !notNuclei {
		t.Fatalf("docker-compose 应被判为非 nuclei 且不产出候选（cands=%d notNuclei=%v）", len(cands), notNuclei)
	}
	nuclei := []byte("id: demo\ninfo:\n  name: demo\n  severity: high\nhttp:\n  - method: GET\n    path: [\"/\"]\n    matchers:\n      - type: status\n        status: [200]\n")
	cands, notNuclei = cvePocCandidatesFor("demo.yaml", nuclei, "CVE-2026-1")
	if len(cands) != 1 || notNuclei || cands[0].Format != "nuclei" {
		t.Fatalf("合法 nuclei 应原样入库（cands=%d notNuclei=%v）", len(cands), notNuclei)
	}
}

func TestCvePocSkipEntry(t *testing.T) {
	if !cvePocSkipEntry("repo/.github/workflows/ci.yml", "ci.yml") {
		t.Fatal(".github 应跳过")
	}
	if !cvePocSkipEntry("repo/requirements.txt", "requirements.txt") {
		t.Fatal("requirements.txt 应跳过")
	}
	if cvePocSkipEntry("repo/poc/CVE-2026-1.py", "cve-2026-1.py") {
		t.Fatal("正常 PoC 文件不应跳过")
	}
}

func TestCvePocFromScriptCurl(t *testing.T) {
	script := []byte(`#!/bin/bash
target=$1
curl -s -k -X POST "http://$target/api/v1/login" \
  -H "Content-Type: application/json" \
  -H "X-Token: abc" \
  -d '{"user":"admin"}'
if echo "$resp" | grep -q "admin-token-xyz"; then
  echo vulnerable
fi
`)
	out := cvePocFromScript(script, "CVE-2026-12345", "CVE-2026-12345")
	if len(out) == 0 {
		t.Fatal("应当从 curl 命令产出模板")
	}
	c := out[0]
	body := string(c.Content)
	if !strings.Contains(body, "{{BaseURL}}/api/v1/login") {
		t.Fatalf("路径应以 {{BaseURL}} 开头: %s", body)
	}
	if !strings.Contains(body, "POST") {
		t.Fatalf("方法应为 POST: %s", body)
	}
	if !strings.Contains(body, "X-Token") {
		t.Fatalf("应保留自定义头: %s", body)
	}
	if !strings.Contains(body, "admin-token-xyz") {
		t.Fatalf("应带上响应关键字判据: %s", body)
	}
	if c.Weak {
		t.Fatal("有关键字判据时不应标记 Weak")
	}
	if _, err := pocparse.Parse(c.Content, "fallback"); err != nil {
		t.Fatalf("模板非法: %v", err)
	}
}

func TestCvePocFromScriptPython(t *testing.T) {
	script := []byte(`import requests
url = "http://target/index.php?id=1"
r = requests.get(url, headers={"User-Agent": "poc", "X-Api-Key": "k"}, timeout=10)
if "sql-syntax-error-marker" in r.text:
    print("vuln")
`)
	out := cvePocFromScript(script, "CVE-2026-2222", "CVE-2026-2222")
	if len(out) == 0 {
		t.Fatal("应当从 python requests 产出模板")
	}
	body := string(out[0].Content)
	if !strings.Contains(body, "/index.php?id=1") {
		t.Fatalf("应保留路径与查询串: %s", body)
	}
	if !strings.Contains(body, "sql-syntax-error-marker") {
		t.Fatalf("应带上 in r.text 判据: %s", body)
	}
	if _, err := pocparse.Parse(out[0].Content, "fallback"); err != nil {
		t.Fatalf("模板非法: %v", err)
	}
}

func TestCvePocFromScriptHTTPClient(t *testing.T) {
	script := []byte(`import http.client, json
c = http.client.HTTPConnection(target, 8080, timeout=25)
c.request("POST", "/api/x", body=b"san")
raw = c.getresponse().read().decode()
if "NAMESPACED_TAG_RETAINED" in raw:
    print("vuln")
`)
	out := cvePocFromScript(script, "CVE-2026-59167", "CVE-2026-59167")
	if len(out) == 0 {
		t.Fatal("应当从 http.client 产出模板")
	}
	body := string(out[0].Content)
	if !strings.Contains(body, "POST") || !strings.Contains(body, "/api/x") {
		t.Fatalf("方法或路径不对: %s", body)
	}
	if !strings.Contains(body, "NAMESPACED_TAG_RETAINED") {
		t.Fatalf("应带上 in raw 判据: %s", body)
	}
	if _, err := pocparse.Parse(out[0].Content, "fallback"); err != nil {
		t.Fatalf("模板非法: %v", err)
	}
}

func TestCvePocFromScriptUrllib(t *testing.T) {
	script := []byte(`import urllib.request
url = "http://target/index.php?option=com_x"
req = urllib.request.Request(url, data=b"task=getdatarow", method="POST")
resp = urllib.request.urlopen(req).read().decode()
if "POCBIT-76570-OK" in resp:
    print("ok")
`)
	out := cvePocFromScript(script, "CVE-2026-76570", "CVE-2026-76570")
	if len(out) == 0 {
		t.Fatal("应当从 urllib 产出模板")
	}
	body := string(out[0].Content)
	if !strings.Contains(body, "/index.php?option=com_x") {
		t.Fatalf("路径不对: %s", body)
	}
	if !strings.Contains(body, "POCBIT-76570-OK") {
		t.Fatalf("应带上响应关键字: %s", body)
	}
}

func TestCvePocFromScriptSession(t *testing.T) {
	script := []byte(`import requests
s = requests.Session()
r = s.post("http://target/login", data={"u": "admin"}, timeout=10)
if "welcome-admin" in r.text:
    print("ok")
`)
	out := cvePocFromScript(script, "CVE-2026-7777", "CVE-2026-7777")
	if len(out) == 0 {
		t.Fatal("应当从 requests.Session 产出模板")
	}
	if !strings.Contains(string(out[0].Content), "/login") {
		t.Fatalf("路径不对: %s", string(out[0].Content))
	}
}

func TestCvePocScriptWordsFromJSONKeys(t *testing.T) {
	text := `r = json.loads(raw)
if r.get("EVENT_HANDLER_RETAINED"):
    print("x")
`
	words := cvePocScriptWords(text)
	found := false
	for _, w := range words {
		if w == "EVENT_HANDLER_RETAINED" {
			found = true
		}
	}
	if !found {
		t.Fatalf("应从 r.get(\"KEY\") 提取判据，实际 %v", words)
	}
}

func TestCvePocFromScriptRawHTTP(t *testing.T) {
	txt := []byte("POST /admin/upload HTTP/1.1\nHost: target\nContent-Type: multipart/form-data; boundary=x\n\n--x\n")
	out := cvePocFromScript(txt, "CVE-2026-3333", "CVE-2026-3333")
	if len(out) == 0 {
		t.Fatal("应当从原始 HTTP 请求产出模板")
	}
	if !strings.Contains(string(out[0].Content), "Host: {{Hostname}}") {
		t.Fatalf("Host 必须替换为 {{Hostname}}: %s", string(out[0].Content))
	}
	if !out[0].Weak {
		t.Fatal("没有关键字判据时应标记 Weak")
	}
}

func TestCvePocPyBodyStringLiteral(t *testing.T) {
	got := cvePocPyBody(`data="a=1&b=2"`)
	if got != "a=1&b=2" {
		t.Fatalf("字符串请求体解析错误: got %q", got)
	}
}

func TestCvePocMarkdownCurlBlock(t *testing.T) {
	md := []byte("# 某漏洞\n\n```bash\ncurl 'http://target/api/x?id=1' -H 'Cookie: a=b'\n```\n\n响应里包含 `uid=` 标记\n")
	out := cvePocFromMarkdown(md, "CVE-2026-4444")
	if len(out) == 0 {
		t.Fatal("应当从 markdown 的 curl 代码块产出模板")
	}
	if !strings.Contains(string(out[0].Content), "{{BaseURL}}/api/x?id=1") {
		t.Fatalf("路径不对: %s", string(out[0].Content))
	}
}
