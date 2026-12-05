package icpquery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 二阶段挑战（加速乐 521 的混淆形态）：`var _0x…=[…base64 数组…]` + 自解密执行，
// 最终生成 __jsl_clearance_s。这种无法用文法求值器覆盖——用 node 真实执行脚本体，
// DOM 垫片(document/location/window)捕获 document.cookie 赋值。
//
// node 不可用时返回明确错误（一阶段求解器仍可用，纯 Go）。

var reFirstScriptTag = regexp.MustCompile(`(?s)<script[^>]*>(.*?)</script>`)

// nodeShim 是 node 侧垫片：读挑战体文件、提取 script、Function 参数遮蔽全局、
// 捕获 document.cookie 赋值并输出 JSON。cookie 头从 argv 传入（挑战脚本可能读取
// __jsluid_s 参与计算）。
const nodeShim = `'use strict';
const fs = require('fs');
const body = fs.readFileSync(process.argv[2], 'utf8');
const cookieHeader = process.argv[3] || '';
const m = body.match(/<script[^>]*>([\\s\\S]*?)<\\/script>/);
if (!m) { console.error('NO_SCRIPT'); process.exit(2); }
const script = m[1];
const cookies = {};
const setOne = (v) => {
  String(v).split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) {
      const k = p.slice(0, i).trim();
      if (!(k in cookies)) cookies[k] = p.slice(i + 1).trim();
    }
  });
};
const doc = {
  set cookie(v) { setOne(v); },
  get cookie() { return cookieHeader; },
};
const loc = { href: '', pathname: '/', search: '', hash: '', reload(){}, assign(){}, replace(){} };
const win = { location: loc, document: doc, navigator: { userAgent: 'Mozilla/5.0' } };
const noop = () => {};
try {
  const fn = new Function('document', 'location', 'window', 'navigator',
    'setTimeout', 'setInterval', 'clearTimeout', 'clearInterval', script);
  fn(doc, loc, win, win.navigator, noop, noop, noop, noop);
} catch (e) {
  // 脚本尾部对 location 赋值等在垫片下可能抛错；cookie 已捕获则继续
  if (Object.keys(cookies).length === 0) {
    console.error('EVAL_ERR: ' + (e && e.message));
    process.exit(3);
  }
}
if (Object.keys(cookies).length === 0) { console.error('NO_COOKIE'); process.exit(4); }
console.log(JSON.stringify(cookies));
`

// SolveJSLChallengeViaNode 用 node 执行二阶段混淆挑战体，返回捕获的 cookie。
// cookieHeader 是本次请求携带的 cookie 头（可为空）。
func SolveJSLChallengeViaNode(ctx context.Context, body, cookieHeader string) (map[string]string, error) {
	if !reFirstScriptTag.MatchString(body) {
		return nil, fmt.Errorf("挑战体无 <script> 块")
	}
	nodeBin := findNodeBin()
	if nodeBin == "" {
		return nil, fmt.Errorf("未找到 node（二阶段混淆挑战需要 node 执行；可用环境变量 JW_NODE_BIN 指定路径）")
	}
	dir, err := os.MkdirTemp("", "jsl")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	shimPath := filepath.Join(dir, "shim.js")
	if err := os.WriteFile(shimPath, []byte(nodeShim), 0o644); err != nil {
		return nil, err
	}
	bodyPath := filepath.Join(dir, "challenge.html")
	if err := os.WriteFile(bodyPath, []byte(body), 0o644); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, nodeBin, shimPath, bodyPath, cookieHeader)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("node 执行失败: %s", clip(msg, 200))
	}
	var cookies map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &cookies); err != nil {
		return nil, fmt.Errorf("node 输出解析失败: %w（前 200 字节：%s）", err, clip(out.String(), 200))
	}
	if len(cookies) == 0 {
		return nil, fmt.Errorf("node 未捕获任何 cookie")
	}
	return cookies, nil
}

// findNodeBin 定位 node 可执行文件：JW_NODE_BIN > PATH(node) > PATH(nodejs)。
func findNodeBin() string {
	if v := strings.TrimSpace(os.Getenv("JW_NODE_BIN")); v != "" {
		if _, err := os.Stat(v); err == nil {
			return v
		}
	}
	for _, name := range []string{"node", "nodejs"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}
