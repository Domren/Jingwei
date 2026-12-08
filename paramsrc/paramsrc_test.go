package paramsrc

import (
	"strings"
	"testing"
)

// B6 验收：multipart 报文抽出 dir=query、imgFile=form；JS 参数带文件与片段。

const multipartPacket = "POST /admin28288/ewebeditor/asp/upload_json.asp?dir=file&sid=1 HTTP/1.1\r\n" +
	"Host: target.local\r\n" +
	"Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryabc\r\n" +
	"Cookie: PHPSESSID=abc123; lang=zh\r\n" +
	"X-Token: tk-9988\r\n" +
	"\r\n" +
	"------WebKitFormBoundaryabc\r\n" +
	"Content-Disposition: form-data; name=\"imgFile\"; filename=\"x.asp\"\r\n" +
	"Content-Type: image/gif\r\n" +
	"\r\n" +
	"<%eval request(\"cmd\")%>\r\n" +
	"------WebKitFormBoundaryabc\r\n" +
	"Content-Disposition: form-data; name=\"style\"\r\n" +
	"\r\n" +
	"full\r\n" +
	"------WebKitFormBoundaryabc--\r\n"

func TestExtractFromMultipartPacket(t *testing.T) {
	got := ExtractFromPacket(multipartPacket, "http://target.local/admin28288/upload")
	byKey := map[string]ParamSource{}
	for _, p := range got {
		byKey[p.Source+"|"+p.Name] = p
	}
	if p, ok := byKey["query|dir"]; !ok || p.Value != "file" {
		t.Fatalf("query 参数 dir=file 未抽出: %+v", got)
	}
	if p, ok := byKey["form|imgFile"]; !ok || p.Value != "[文件]" {
		t.Fatalf("multipart 文件字段 imgFile 未抽出: %+v", got)
	}
	if p, ok := byKey["form|style"]; !ok || p.Value != "full" {
		t.Fatalf("multipart 普通字段 style 未抽出: %+v", got)
	}
	if _, ok := byKey["cookie|PHPSESSID"]; !ok {
		t.Fatalf("Cookie 参数未抽出: %+v", got)
	}
	if _, ok := byKey["header|x-token"]; !ok {
		t.Fatalf("自定义请求头未抽出: %+v", got)
	}
	// 文件内容不得进台账（只留 [文件]），避免把 webshell 字节写进参数来源表。
	for _, p := range got {
		if strings.Contains(p.Value, "eval request") {
			t.Fatalf("文件内容被写进参数值: %+v", p)
		}
	}
}

func TestExtractJSONBody(t *testing.T) {
	pkt := "POST /api/user/update HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n\r\n" +
		`{"id":1001,"role":"admin","profile":{"nick":"a"}}`
	got := ExtractFromPacket(pkt, "http://t/api/user/update")
	names := map[string]string{}
	for _, p := range got {
		names[p.Name] = p.Source
	}
	for _, want := range []string{"id", "role", "nick"} {
		if names[want] != "json" {
			t.Fatalf("JSON 键 %s 未按 json 抽出: %+v", want, got)
		}
	}
}

// JS 反推：参数名只在脚本里出现，来源应指向脚本并带片段。
func TestDeriveFromDocsJS(t *testing.T) {
	docs := []Doc{
		{URL: "http://t/index.html", ContentType: "text/html", Body: "<html>no params here</html>"},
		{URL: "http://t/static/js/upload.js", ContentType: "application/javascript",
			Body: "function up(){var imgFile=$('#f').val();$.post('/upload',{imgFile:imgFile})}"},
	}
	ps, ok := DeriveFromDocs("imgFile", docs)
	if !ok {
		t.Fatal("JS 中出现的参数应能反推出来源")
	}
	if ps.Source != "js" || ps.JSFile != "http://t/static/js/upload.js" {
		t.Fatalf("来源类型/文件不对: %+v", ps)
	}
	if !strings.Contains(ps.Snippet, "imgFile") {
		t.Fatalf("片段应包含参数名: %q", ps.Snippet)
	}
}

// 整词匹配：id 不能命中 valid。
func TestDeriveFromDocsWordBoundary(t *testing.T) {
	docs := []Doc{{URL: "http://t/a.json", ContentType: "application/json", Body: `{"valid":true}`}}
	if _, ok := DeriveFromDocs("id", docs); ok {
		t.Fatal("id 不应命中 valid")
	}
}
