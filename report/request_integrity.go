package report

import (
	"regexp"
	"strings"
)

// P22 · 报告 POC 的请求报文必须完整。
//
// 渗透测试报告的 PoC 要能直接粘进 Burp/Repeater、nc 或任意 socket 客户端复现，
// 所以请求侧不允许 curl 命令、也不允许只写请求行/摘要的"简略报文"。响应侧可以
// 裁剪成"响应头 + 命中片段"（见 clipHTTPResponseForReport）——请求和响应标准不同。
//
// 这里只做"结构完整性"判定，不校验协议语义：首行带 HTTP 版本、有头块、有头体
// 空行分隔就算完整报文。非 HTTP 协议(raw)由 isRawProtocol 单独处理，不走这里。

var (
	httpRequestLineRE = regexp.MustCompile(`^[A-Z][A-Z0-9_-]*\s+\S+\s+HTTP/\d(?:\.\d)?$`)
	curlStartRE       = regexp.MustCompile(`(?i)^\s*curl\s`)
)

// IsCompleteHTTPRequest reports whether raw is a full, replayable HTTP request
// packet: a request line with an HTTP version, at least one header, and the
// blank line separating headers from body. Curl commands and abbreviated forms
// (method + URL only) are rejected — they are not raw packets.
func IsCompleteHTTPRequest(raw string) bool {
	// 只裁首部空白，不裁尾部：末尾的 \r\n\r\n 是"头体分界"，trim 掉会把
	// 合法的 GET（无 body）误判成不完整。
	raw = strings.TrimLeft(raw, " \t\r\n")
	if raw == "" || curlStartRE.MatchString(raw) {
		return false
	}
	// 统一换行后切头/体；必须有空行分隔（无 body 的 GET 也要有）。
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	head, _, ok := strings.Cut(norm, "\n\n")
	if !ok {
		return false
	}
	lines := strings.Split(head, "\n")
	if len(lines) < 2 {
		return false // 只有请求行，没有头
	}
	if !httpRequestLineRE.MatchString(strings.TrimSpace(lines[0])) {
		return false
	}
	// 至少一个合法头行 Name: value。
	hasHeader := false
	for _, line := range lines[1:] {
		if name, _, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) != "" {
			hasHeader = true
			break
		}
	}
	return hasHeader
}

// RequestForReport normalises a request for the PoC section. Complete raw
// packets pass through verbatim; anything else (curl, abbreviated lines) is
// replaced by an explicit marker so the report never presents a non-replayable
// request as if it were a raw packet.
func RequestForReport(raw, placeholder string) (string, bool) {
	if IsCompleteHTTPRequest(raw) {
		return raw, true
	}
	return placeholder, false
}
