package icpquery

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// 滑块脚本是 Go 原始字符串里的 Node.js 源码，曾经因为 AI 生成的重复代码块
// 导致 node 直接 SyntaxError（continue 落在循环外），查询全程静默失败。
// 这里用 node --check 做回归，保证嵌入的脚本永远是可执行语法。
func TestBeianBrowserScriptSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node 不可用，跳过 JS 语法检查")
	}
	p := filepath.Join(t.TempDir(), "beian.cjs")
	if err := os.WriteFile(p, []byte(beianBrowserScript), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, "--check", p).CombinedOutput()
	if err != nil {
		t.Fatalf("滑块脚本语法错误: %v\n%s", err, out)
	}
}
