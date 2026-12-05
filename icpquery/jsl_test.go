package icpquery

import (
	"strings"
	"testing"
)

// liveSample 是 2026-12-03 直接从 beian.miit.gov.cn 实测抓到的加速乐第一阶段
// 521 挑战原文（逐字符保真，含全部混淆表达式）。求解器对它求值应产出
// __jsl_clearance_s cookie 及属性。
const liveSample = `<script>document.cookie=('_')+('_')+('j')+('s')+('l')+('_')+('c')+('l')+('e')+('a')+('r')+('a')+('n')+('c')+('e')+('_')+('s')+('=')+(-~0+'')+(3+4+'')+(-~(8)+'')+(6+'')+(-~1+'')+(9-1*2+'')+(4+'')+((1+[4]>>1)+'')+(3+'')+(~~[]+'')+('.')+(2+'')+(-~(4)+'')+(2+2+'')+('|')+('-')+((+true)+'')+('|')+('Q')+(~~{}+'')+('u')+(-~(4)+'')+([2]*(3)+'')+('A')+('U')+('p')+('j')+('m')+('m')+('I')+('M')+('H')+('O')+('t')+('p')+('H')+('v')+(-~[]+'')+('F')+((+false)+'')+('f')+(1+5+'')+((+false)+'')+('X')+(4+'')+('%')+(3+'')+('D')+(';')+(' ')+('M')+('a')+('x')+('-')+('a')+('g')+('e')+('=')+((2^1)+'')+(-~[5]+'')+(~~[]+'')+(~~''+'')+(';')+(' ')+('P')+('a')+('t')+('h')+('=')+('/')+(';')+(' ')+('S')+('a')+('m')+('e')+('S')+('i')+('t')+('e')+('=')+('N')+('o')+('n')+('e')+(';')+(' ')+('S')+('e')+('c')+('u')+('r')+('e');location.href=location.pathname+location.search</script>`

// 验证点：按 JS 语义手工推演的期望值。
//
//	-~0=1 | 3+4=7 | -~8=9 | 6 | -~1=2 | 9-2=7 | 4 | (1+[4]>>1)="14">>1=7 | 3 | ~~[]=0
//	→ "1796274730" + "." + "2"+"5"+"4" = 1796274730.254
//	-~4=5 | 2+2=4 | +true=1 | ~~{}=0 | -~4=5 | [2]*3=6 | -~[]=1 | +false=0 | 1+5=6 | 0 | 4%3D
//	2^1=3 | -~5=6 | ~~[]=0 | ~~''=0 → Max-age=3600
func TestSolveJSLChallengeLiveSample(t *testing.T) {
	cookies, err := SolveJSLChallenge(liveSample)
	if err != nil {
		t.Fatalf("求解失败: %v", err)
	}
	val, ok := cookies["__jsl_clearance_s"]
	if !ok {
		t.Fatalf("未解出 __jsl_clearance_s: %v", cookies)
	}
	// 结构校验：JSL cookie 形如 "<时间戳毫秒>.<3位>|-1|<base64哈希>"
	if !strings.Contains(val, ".") || !strings.Contains(val, "|-1|") {
		t.Fatalf("cookie 形状异常: %q", val)
	}
	prefix := strings.SplitN(val, ".", 2)[0]
	if !isAllDigits(prefix) {
		t.Fatalf("cookie 时间戳前缀应全为数字: %q", val)
	}
	if !strings.HasSuffix(val, "%3D") {
		t.Fatalf("cookie 应以 URL 编码的等号（%%3D）结尾: %q", val)
	}
}

const liveSample2 = `<script>document.cookie=('_')+('_')+('j')+('s')+('l')+('_')+('c')+('l')+('e')+('a')+('r')+('a')+('n')+('c')+('e')+('_')+('s')+('=')+(-~0+'')+(3+4+'')+(1+8+'')+(1+5+'')+(2+'')+(9-1*2+'')+((1+[2])/[2]+'')+(-~{}+'')+((2)*[4]+'')+((1<<1)+'')+('.')+((1+[2])/[2]+'')+(-~1+'')+((+true)+'')+('|')+('-')+(-~{}+'')+('|')+('X')+('d')+('z')+('N')+('q')+('S')+(-~0+'')+('T')+('o')+('C')+(-~(4)+'')+('o')+(-~[6]+'')+('f')+((1+[0])/[2]+'')+('I')+('v')+('J')+('J')+(7+'')+('V')+('x')+('D')+('S')+('K')+('a')+('Q')+('%')+((1|2)+'')+('D')+(';')+(' ')+('M')+('a')+('x')+('-')+('a')+('g')+('e')+('=')+(3+'')+(2+4+'')+(~~{}+'')+((+false)+'')+(';')+(' ')+('P')+('a')+('t')+('h')+('=')+('/')+(';')+(' ')+('S')+('a')+('m')+('e')+('S')+('i')+('t')+('e')+('=')+('N')+('o')+('n')+('e')+(';')+(' ')+('S')+('e')+('c')+('u')+('r')+('e');location.href=location.pathname+location.search</script>`

// 样本 2 引入了新混淆构造：位运算 | <<、数组除法 (1+[2])/[2]、数组乘法 2*[4]。
func TestSolveJSLChallengeLiveSample2(t *testing.T) {
	cookies, err := SolveJSLChallenge(liveSample2)
	if err != nil {
		t.Fatalf("求解失败: %v", err)
	}
	val, ok := cookies["__jsl_clearance_s"]
	if !ok {
		t.Fatalf("未解出 __jsl_clearance_s: %v", cookies)
	}
	// 手工推演：1,7,9,6,2,7,6,1,8,2 + "." + 6,2,1 → 时间戳段
	if !strings.HasPrefix(val, "1796276182.621|") {
		t.Fatalf("cookie 前缀与手工推演不符: %q", val)
	}
	if !strings.Contains(val, "|-1|XdzNqS1ToC5o7f5IvJJ7VxDSKaQ%3D") {
		t.Fatalf("cookie 哈希段与手工推演不符: %q", val)
	}
	if cookies["Max-age"] != "3600" {
		t.Fatalf("Max-age 应为 3600: %v", cookies)
	}
}

func TestSolveJSLChallengeEvalSemantics(t *testing.T) {
	// 每个挑战里出现过的混淆形态逐一验证求值语义。
	cases := []struct {
		expr   string
		expect string
	}{
		{`(-~0+'')`, "1"},
		{`(3+4+'')`, "7"},
		{`(-~(8)+'')`, "9"},
		{`(9-1*2+'')`, "7"},
		{`((1+[4]>>1)+'')`, "7"}, // 1+[4]="14"，"14">>1=7（+ 优先级高于 >>）
		{`(~~[]+'')`, "0"},       // ~~0
		{`(~~{}+'')`, "0"},       // ~~NaN=0
		{`((+true)+'')`, "1"},    // +true
		{`((+false)+'')`, "0"},   // +false
		{`([2]*(3)+'')`, "6"},    // ToNumber([2])*3
		{`(-~[]+'')`, "1"},       // -~0
		{`(-~[5]+'')`, "6"},      // -~5
		{`((2^1)+'')`, "3"},      // 2^1
		{`(~~''+'')`, "0"},       // ~~""=~~0
		{`(2+2+'')`, "4"},
		{`(1+5+'')`, "6"},
		// 样本 2 新增构造
		{`((1+[2])/[2]+'')`, "6"}, // "12"/[2]=12/2=6
		{`((1+[0])/[2]+'')`, "5"}, // "10"/[2]=10/2=5
		{`((2)*[4]+'')`, "8"},     // 2*[4]=8
		{`((1<<1)+'')`, "2"},      // 1<<1=2
		{`((1|2)+'')`, "3"},       // 1|2=3
		{`((-~{})+'')`, "1"},      // -~NaN=-(-1)=1
		{`(!0+'')`, "true"},       // !0=true
		{`(!1+'')`, "false"},      // !1=false
		{`(![]+'')`, "false"},     // 空数组为真值
		{`((1&&2)+'')`, "2"},      // 逻辑与返回操作数
		{`((0||5)+'')`, "5"},      // 逻辑或返回操作数
	}
	for _, c := range cases {
		got, err := evalJSExpr(c.expr)
		if err != nil {
			t.Errorf("eval(%s) 报错: %v", c.expr, err)
			continue
		}
		if s, _ := got.(string); s != c.expect {
			t.Errorf("eval(%s) = %v, want %s", c.expr, got, c.expect)
		}
	}
}

// 二代 go() 挑战样本：2026-12-05 从 beian.miit.gov.cn 实测抓到的参数原文。
// 暴力破解命中 "J0" 字符对，拼出正确的 __jsl_clearance_s 值。
const goChallengeSample = `<script>var _0x25b3=['w7bDusOFMw=='];function hash(_0x20a76d){/* sha1 */}
go({"bts":["1796433741.984|0|qJU","FvTwMQpOBXQZAYvy6Oz3K8%3D"],"chars":"M0XHPZjoTUMJkrbrnMPaCq","ct":"4f2ed556d7287b01123cc17e2cdcd095b80a066c","ha":"sha1","is":true,"tn":"__jsl_clearance_s","vt":"3600","wt":"1500"})</script>`

func TestSolveJSLChallengeGoSHA1(t *testing.T) {
	cookies, err := SolveJSLChallenge(goChallengeSample)
	if err != nil {
		t.Fatalf("求解失败: %v", err)
	}
	want := "1796433741.984|0|qJUJ0FvTwMQpOBXQZAYvy6Oz3K8%3D"
	if got := cookies["__jsl_clearance_s"]; got != want {
		t.Fatalf("cookie 值错误: got %q, want %q", got, want)
	}
	if cookies["Max-age"] != "3600" || cookies["Path"] != "/" {
		t.Fatalf("属性解析错误: %v", cookies)
	}
}

func TestHashFunc(t *testing.T) {
	// "abc" 的标准摘要，验证 md5/sha1/sha256 三种算法路径。
	cases := map[string]string{
		"md5":    "900150983cd24fb0d6963f7d28e17f72",
		"sha1":   "a9993e364706816aba3e25717850c26c9cd0d89d",
		"sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	}
	for ha, want := range cases {
		if got := hashFunc(ha)("abc"); got != want {
			t.Fatalf("%s(abc) = %s, want %s", ha, got, want)
		}
	}
	if hashFunc("unknown") != nil {
		t.Fatal("未知算法应返回 nil")
	}
}

func TestParseCookieString(t *testing.T) {
	out := parseCookieString("__jsl_clearance_s=1796274730.254|-1|Q0u5%3D; Max-age=3600; Path=/; SameSite=None; Secure")
	if out["__jsl_clearance_s"] != "1796274730.254|-1|Q0u5%3D" {
		t.Fatalf("cookie 值错误: %v", out)
	}
	if out["Max-age"] != "3600" || out["Path"] != "/" {
		t.Fatalf("属性解析错误: %v", out)
	}
}

func TestSolveJSLChallengeRejectsUnknown(t *testing.T) {
	if _, err := SolveJSLChallenge("just some text"); err == nil {
		t.Fatal("对无挑战内容应报错")
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
