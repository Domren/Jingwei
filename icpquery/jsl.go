// Package icpquery 实现工信部 ICP/IP地址/域名信息备案管理系统（beian.miit.gov.cn）
// 的查询客户端：加速乐（JSL）WAF 521 挑战求解、点选验证码对接、按主办单位名称
// 分页查询备案记录。查询结果供平台资产测绘使用（域名 → 根域资产 → 企业范围）。
//
// 防护栈（2026-12 实测确认）：
//  1. 加速乐 WAF：裸 HTTP 请求返回 521 + JS 挑战（document.cookie 字符串拼接混淆），
//     解出 __jsl_clearance_s 后携带重放方可正常访问；
//  2. 应用层：token/sign 头 + 点选验证码（图片含汉字，按提示顺序点击）；
//  3. 频控：公共查询有严格限速，客户端内置了保守的请求间隔。
package icpquery

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// reJSLChallengeScript 提取挑战页里的 document.cookie 赋值表达式（一代）。
var reJSLChallengeScript = regexp.MustCompile(`(?s)document\.cookie\s*=\s*(.*?);\s*(?:location\.href|setTimeout|location\.reload)`)
var reScriptTag = regexp.MustCompile(`(?s)<script[^>]*>(.*?)</script>`)

// goChallenge 是加速乐二代挑战的形态：go({...}) 传参，脚本在浏览器里遍历
// chars 字符对、哈希后与目标 ct 比对，命中即写 __jsl_clearance_s。
// 站点在一代/二代间随机切换，两种都必须支持。
type goChallenge struct {
	BTS   []string `json:"bts"`   // [前缀, 后缀]
	Chars string   `json:"chars"` // 候选字符表
	CT    string   `json:"ct"`    // 目标哈希（十六进制）
	HA    string   `json:"ha"`    // 哈希算法：md5 / sha1 / sha256
	TN    string   `json:"tn"`    // cookie 名，通常 __jsl_clearance_s
	VT    string   `json:"vt"`    // Max-age
}

var reGoChallenge = regexp.MustCompile(`(?s)go\(\s*(\{.*?\})\s*\)`)

// SolveJSLChallenge 解析加速乐 521 挑战页里的 document.cookie 赋值表达式并求值，
// 返回该 cookie 串里的全部名值对（通常含 __jsl_clearance_s 及 Max-age 等属性）。
// 求值覆盖挑战文法：字符串拼接（'x'）+ 数字字面量、true/false、[]、{}、[n]、
// 单元运算（~ + -）与二元运算（+ - * / ^ >>），按 JS 的类型转换语义执行。
func SolveJSLChallenge(body string) (map[string]string, error) {
	raw := strings.TrimSpace(body)
	if raw == "" {
		return nil, fmt.Errorf("挑战体为空")
	}
	// 挑战可能是整页（带 <script> 标签）或纯脚本体；先剥标签。
	if strings.Contains(raw, "<script") {
		block := reScriptTag.FindStringSubmatch(raw)
		if block == nil {
			return nil, fmt.Errorf("未找到 <script> 块")
		}
		raw = block[1]
	}
	// 二代形态：go({...}) 参数 + 哈希暴力破解。
	if g := reGoChallenge.FindStringSubmatch(raw); g != nil {
		cookies, err := solveGoChallenge(g[1])
		if err != nil {
			return nil, fmt.Errorf("二代 go() 挑战求解失败: %w", err)
		}
		return cookies, nil
	}

	// 一代形态：document.cookie = <混淆表达式>。
	sub := reJSLChallengeScript.FindStringSubmatch(raw)
	if sub == nil {
		return nil, fmt.Errorf("未找到 document.cookie 赋值或 go() 挑战（样本前 120 字节：%q）", clip(raw, 120))
	}
	val, err := evalJSExpr(strings.TrimSpace(sub[1]))
	if err != nil {
		return nil, fmt.Errorf("挑战表达式求值失败: %w", err)
	}
	cookieStr, ok := val.(string)
	if !ok {
		return nil, fmt.Errorf("求值结果不是字符串: %v", val)
	}
	return parseCookieString(cookieStr), nil
}

// solveGoChallenge 解二代挑战：遍历 chars 里的字符对，拼到 bts[0]+c1+c2+bts[1]，
// 按 ha 指定的算法哈希，等于 ct 即为正确 cookie 值。chars 通常 20 字符 → 400 次哈希，
// 毫秒级完成。返回可直接写进请求头的 cookie 名值对。
func solveGoChallenge(params string) (map[string]string, error) {
	var ch goChallenge
	if err := json.Unmarshal([]byte(params), &ch); err != nil {
		return nil, fmt.Errorf("go() 参数解析失败: %w", err)
	}
	if len(ch.BTS) < 2 || ch.Chars == "" || ch.CT == "" {
		return nil, fmt.Errorf("go() 参数不完整: %+v", ch)
	}
	name := strings.TrimSpace(ch.TN)
	if name == "" {
		name = "__jsl_clearance_s"
	}
	target := strings.ToLower(strings.TrimSpace(ch.CT))
	hashOf := hashFunc(ch.HA)
	if hashOf == nil {
		return nil, fmt.Errorf("未知哈希算法 %q", ch.HA)
	}
	for _, c1 := range ch.Chars {
		for _, c2 := range ch.Chars {
			candidate := ch.BTS[0] + string(c1) + string(c2) + ch.BTS[1]
			if hashOf(candidate) == target {
				out := map[string]string{name: candidate, "Path": "/"}
				if v := strings.TrimSpace(ch.VT); v != "" {
					out["Max-age"] = v
				}
				return out, nil
			}
		}
	}
	return nil, fmt.Errorf("字符对穷举未命中目标哈希（chars=%d 字符, ha=%s）", len([]rune(ch.Chars)), ch.HA)
}

// hashFunc 返回指定算法的「字符串→十六进制摘要」函数。
func hashFunc(ha string) func(string) string {
	switch strings.ToLower(strings.TrimSpace(ha)) {
	case "md5":
		return func(s string) string {
			sum := md5.Sum([]byte(s))
			return hex.EncodeToString(sum[:])
		}
	case "sha1", "":
		return func(s string) string {
			sum := sha1.Sum([]byte(s))
			return hex.EncodeToString(sum[:])
		}
	case "sha256":
		return func(s string) string {
			sum := sha256.Sum256([]byte(s))
			return hex.EncodeToString(sum[:])
		}
	default:
		return nil
	}
}

// parseCookieString 把 "name=value; Max-age=3600; Path=/; ..." 拆成名值对；
// 只保留值里有 '=' 的段（属性如 Secure、HttpOnly 无值，跳过）。
func parseCookieString(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.Index(part, "=")
		if eq <= 0 {
			continue // Secure/HttpOnly 等无值属性
		}
		name := strings.TrimSpace(part[:eq])
		value := strings.TrimSpace(part[eq+1:])
		if _, dup := out[name]; !dup {
			out[name] = value
		}
	}
	return out
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ── JS 表达式求值器（挑战文法子集）─────────────────────────────────────────
//
// 文法（按 JS 优先级从低到高）：
//
//	expr   := xor
//	xor    := shift ('^' shift)*
//	shift  := add (('>>'|'<<') add)*
//	add    := mul (('+'|'-') mul)*
//	mul    := unary (('*'|'/'|'%') unary)*
//	unary  := ('-'|'+'|'~') unary | primary
//	primary:= '(' expr ')' | 'string' | number | true | false | '[' args ']' | '{' '}'
//
// 值语义（JS）：number / string / bool / array / object / null。
// 关键转换：'+' 有一侧为字符串（含数组/对象 ToPrimitive 后）时做拼接，否则数值相加；
// ~ 与 >> ^ 走 ToInt32；~~{} = 0、~~[] = 0、-~x = x+1、1+[4] = "14" 而 "14">>1 = 7。

type jsVal struct {
	kind int // jsNum/jsStr/jsBool/jsArr/jsObj/jsNull
	num  float64
	str  string
	arr  []jsVal
}

const (
	jsNum = iota
	jsStr
	jsBool
	jsArr
	jsObj
	jsNull
)

type jsParser struct {
	toks []jsTok
	i    int
}

type jsTok struct {
	kind string // "num" "str" "op" "word"
	text string
	num  float64
}

func tokenizeJS(src string) ([]jsTok, error) {
	rs := []rune(src)
	var toks []jsTok
	i := 0
	for i < len(rs) {
		r := rs[i]
		switch {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			i++
		case r == '\'' || r == '"':
			quote := r
			i++
			var sb strings.Builder
			for i < len(rs) && rs[i] != quote {
				if rs[i] == '\\' && i+1 < len(rs) {
					// \xHH / 简单转义
					if rs[i+1] == 'x' && i+3 < len(rs) {
						hex, err := strconv.ParseInt(string(rs[i+2:i+4]), 16, 32)
						if err == nil {
							sb.WriteRune(rune(hex))
							i += 4
							continue
						}
					}
					sb.WriteRune(rs[i+1])
					i += 2
					continue
				}
				sb.WriteRune(rs[i])
				i++
			}
			if i >= len(rs) {
				return nil, fmt.Errorf("字符串未闭合")
			}
			i++ // 跳过收尾引号
			toks = append(toks, jsTok{kind: "str", text: sb.String()})
		case r >= '0' && r <= '9':
			j := i
			for j < len(rs) && (rs[j] >= '0' && rs[j] <= '9' || rs[j] == '.') {
				j++
			}
			n, err := strconv.ParseFloat(string(rs[i:j]), 64)
			if err != nil {
				return nil, fmt.Errorf("数字解析失败: %s", string(rs[i:j]))
			}
			toks = append(toks, jsTok{kind: "num", num: n})
			i = j
		case r == '>' && i+1 < len(rs) && rs[i+1] == '>':
			toks = append(toks, jsTok{kind: "op", text: ">>"})
			i += 2
		case r == '<' && i+1 < len(rs) && rs[i+1] == '<':
			toks = append(toks, jsTok{kind: "op", text: "<<"})
			i += 2
		case r == '|' && i+1 < len(rs) && rs[i+1] == '|':
			toks = append(toks, jsTok{kind: "op", text: "||"})
			i += 2
		case r == '&' && i+1 < len(rs) && rs[i+1] == '&':
			toks = append(toks, jsTok{kind: "op", text: "&&"})
			i += 2
		case r == '(' || r == ')' || r == '[' || r == ']' || r == '{' || r == '}' ||
			r == '+' || r == '-' || r == '*' || r == '/' || r == '^' || r == '~' || r == '%' ||
			r == ',' || r == ';' || r == '|' || r == '&' || r == '!':
			toks = append(toks, jsTok{kind: "op", text: string(r)})
			i++
		case isJSLetter(r):
			j := i
			for j < len(rs) && isJSLetter(rs[j]) {
				j++
			}
			toks = append(toks, jsTok{kind: "word", text: string(rs[i:j])})
			i = j
		default:
			return nil, fmt.Errorf("无法识别的字符 %q", string(r))
		}
	}
	return toks, nil
}

func isJSLetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || r == '$'
}

// evalJSExpr 求值一条挑战表达式，返回其最终标量值。
func evalJSExpr(src string) (any, error) {
	toks, err := tokenizeJS(src)
	if err != nil {
		return nil, err
	}
	p := &jsParser{toks: toks}
	v, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.i < len(p.toks) {
		return nil, fmt.Errorf("表达式末尾有多余 token %q", p.toks[p.i].text)
	}
	switch v.kind {
	case jsNum:
		if math.IsNaN(v.num) {
			return nil, fmt.Errorf("求值结果为 NaN")
		}
		return fmtJSNumber(v.num), nil
	case jsStr:
		return v.str, nil
	case jsBool:
		return strconv.FormatBool(v.num == 1), nil
	default:
		return nil, fmt.Errorf("求值结果不是标量")
	}
}

func (p *jsParser) peek() (jsTok, bool) {
	if p.i < len(p.toks) {
		return p.toks[p.i], true
	}
	return jsTok{}, false
}

func (p *jsParser) next() (jsTok, bool) {
	t, ok := p.peek()
	if ok {
		p.i++
	}
	return t, ok
}

// parseExpr 是顶层（||）。JS 语义：返回操作数本身（短路），不是布尔值。
func (p *jsParser) parseExpr() (jsVal, error) {
	left, err := p.parseAnd()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || t.text != "||" {
			return left, nil
		}
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return jsVal{}, err
		}
		if !toBoolean(left) {
			left = right
		}
	}
}

// parseAnd 处理 &&（同样返回操作数）。
func (p *jsParser) parseAnd() (jsVal, error) {
	left, err := p.parseBitOr()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || t.text != "&&" {
			return left, nil
		}
		p.next()
		right, err := p.parseBitOr()
		if err != nil {
			return jsVal{}, err
		}
		if toBoolean(left) {
			left = right
		}
	}
}

// parseBitOr 处理 |（按位或，ToInt32）。
func (p *jsParser) parseBitOr() (jsVal, error) {
	left, err := p.parseXor()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || t.text != "|" {
			return left, nil
		}
		p.next()
		right, err := p.parseXor()
		if err != nil {
			return jsVal{}, err
		}
		l, r := toInt32(left), toInt32(right)
		left = jsVal{kind: jsNum, num: float64(l | r)}
	}
}

func (p *jsParser) parseXor() (jsVal, error) {
	left, err := p.parseBitAnd()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || t.text != "^" {
			return left, nil
		}
		p.next()
		right, err := p.parseBitAnd()
		if err != nil {
			return jsVal{}, err
		}
		l, r := toInt32(left), toInt32(right)
		left = jsVal{kind: jsNum, num: float64(l ^ r)}
	}
}

// parseBitAnd 处理 &（按位与，ToInt32）。
func (p *jsParser) parseBitAnd() (jsVal, error) {
	left, err := p.parseShift()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || t.text != "&" {
			return left, nil
		}
		p.next()
		right, err := p.parseShift()
		if err != nil {
			return jsVal{}, err
		}
		l, r := toInt32(left), toInt32(right)
		left = jsVal{kind: jsNum, num: float64(l & r)}
	}
}

func (p *jsParser) parseShift() (jsVal, error) {
	left, err := p.parseAdd()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || (t.text != ">>" && t.text != "<<") {
			return left, nil
		}
		p.next()
		right, err := p.parseAdd()
		if err != nil {
			return jsVal{}, err
		}
		l, r := toInt32(left), toInt32(right)
		var res int32
		if t.text == ">>" {
			res = l >> uint(r&0x1f)
		} else {
			res = l << uint(r&0x1f)
		}
		left = jsVal{kind: jsNum, num: float64(res)}
	}
}

func (p *jsParser) parseAdd() (jsVal, error) {
	left, err := p.parseMul()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || (t.text != "+" && t.text != "-") {
			return left, nil
		}
		p.next()
		right, err := p.parseMul()
		if err != nil {
			return jsVal{}, err
		}
		if t.text == "+" {
			left = jsAdd(left, right)
		} else {
			l, r := toNumber(left), toNumber(right)
			left = jsVal{kind: jsNum, num: l - r}
		}
	}
}

func (p *jsParser) parseMul() (jsVal, error) {
	left, err := p.parseUnary()
	if err != nil {
		return jsVal{}, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "op" || (t.text != "*" && t.text != "/" && t.text != "%") {
			return left, nil
		}
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return jsVal{}, err
		}
		l, r := toNumber(left), toNumber(right)
		var res float64
		switch t.text {
		case "*":
			res = l * r
		case "/":
			res = l / r
		case "%":
			res = math.Mod(l, r)
		}
		left = jsVal{kind: jsNum, num: res}
	}
}

func (p *jsParser) parseUnary() (jsVal, error) {
	t, ok := p.peek()
	if ok && t.kind == "op" && (t.text == "-" || t.text == "+" || t.text == "~" || t.text == "!") {
		p.next()
		operand, err := p.parseUnary()
		if err != nil {
			return jsVal{}, err
		}
		switch t.text {
		case "-":
			return jsVal{kind: jsNum, num: -toNumber(operand)}, nil
		case "+":
			return jsVal{kind: jsNum, num: toNumber(operand)}, nil
		case "!":
			return jsVal{kind: jsBool, num: boolNum(!toBoolean(operand))}, nil
		default: // ~
			return jsVal{kind: jsNum, num: float64(^toInt32(operand))}, nil
		}
	}
	return p.parsePrimary()
}

func (p *jsParser) parsePrimary() (jsVal, error) {
	t, ok := p.next()
	if !ok {
		return jsVal{}, fmt.Errorf("表达式意外结束")
	}
	switch t.kind {
	case "num":
		return jsVal{kind: jsNum, num: t.num}, nil
	case "str":
		return jsVal{kind: jsStr, str: t.text}, nil
	case "word":
		switch t.text {
		case "true":
			return jsVal{kind: jsBool, num: 1}, nil
		case "false":
			return jsVal{kind: jsBool, num: 0}, nil
		case "null", "undefined":
			return jsVal{kind: jsNull}, nil
		default:
			return jsVal{}, fmt.Errorf("不支持的标识符 %q", t.text)
		}
	case "op":
		switch t.text {
		case "(":
			v, err := p.parseExpr()
			if err != nil {
				return jsVal{}, err
			}
			closer, ok := p.next()
			if !ok || closer.text != ")" {
				return jsVal{}, fmt.Errorf("缺少右括号")
			}
			return v, nil
		case "[":
			// 数组字面量：[] 或 [n]（挑战里只出现单元素数组）
			var items []jsVal
			for {
				nt, ok := p.peek()
				if !ok {
					return jsVal{}, fmt.Errorf("数组字面量未闭合")
				}
				if nt.kind == "op" && nt.text == "]" {
					p.next()
					break
				}
				item, err := p.parseExpr()
				if err != nil {
					return jsVal{}, err
				}
				items = append(items, item)
				sep, ok := p.peek()
				if ok && sep.kind == "op" && sep.text == "," {
					p.next()
					continue
				}
				if !ok || sep.text != "]" {
					return jsVal{}, fmt.Errorf("数组字面量格式错误")
				}
				p.next()
				break
			}
			return jsVal{kind: jsArr, arr: items}, nil
		case "{":
			// 空对象字面量 {}
			closer, ok := p.peek()
			if ok && closer.kind == "op" && closer.text == "}" {
				p.next()
				return jsVal{kind: jsObj}, nil
			}
			return jsVal{}, fmt.Errorf("仅支持空对象字面量 {}")
		}
	}
	return jsVal{}, fmt.Errorf("意外 token %q", t.text)
}

// jsAdd 实现 JS '+'：任一侧（ToPrimitive 后）为字符串 → 拼接；否则数值相加。
func jsAdd(l, r jsVal) jsVal {
	lPrim, rPrim := toPrimitive(l), toPrimitive(r)
	if lPrim.kind == jsStr || rPrim.kind == jsStr {
		return jsVal{kind: jsStr, str: toStringJS(lPrim) + toStringJS(rPrim)}
	}
	return jsVal{kind: jsNum, num: toNumber(lPrim) + toNumber(rPrim)}
}

// toBoolean 实现 JS ToBoolean（本文法所需子集）。
func toBoolean(v jsVal) bool {
	switch v.kind {
	case jsBool:
		return v.num == 1
	case jsNum:
		return v.num != 0 && !math.IsNaN(v.num)
	case jsStr:
		return v.str != ""
	case jsArr, jsObj:
		return true
	}
	return false // null / undefined
}

func boolNum(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// toPrimitive：数组 → 其字符串形式；对象 → "[object Object]"；其余原样。
func toPrimitive(v jsVal) jsVal {
	if v.kind == jsArr || v.kind == jsObj {
		return jsVal{kind: jsStr, str: toStringJS(v)}
	}
	return v
}

// toNumber 实现 JS ToNumber（本文法所需子集）。
func toNumber(v jsVal) float64 {
	switch v.kind {
	case jsNum:
		return v.num
	case jsStr:
		s := strings.TrimSpace(v.str)
		if s == "" {
			return 0
		}
		// JS parseFloat：取合法前缀；ParseFloat 全串或失败即 NaN，覆盖挑战取值（"14" 等）。
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return math.NaN()
		}
		return f
	case jsBool:
		return v.num
	case jsArr:
		if len(v.arr) == 0 {
			return 0
		}
		if len(v.arr) == 1 {
			return toNumber(toPrimitive(v))
		}
		return math.NaN()
	default: // obj / null
		if v.kind == jsNull {
			return 0
		}
		return math.NaN()
	}
}

// toInt32 实现 JS ToInt32（NaN/Inf → 0；取模 2^32 环绕）。
func toInt32(v jsVal) int32 {
	f := toNumber(v)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	t := math.Trunc(f)
	m := int64(math.Mod(t, 4294967296))
	if m < 0 {
		m += 4294967296
	}
	if m >= 2147483648 {
		m -= 4294967296
	}
	return int32(m)
}

// toStringJS 实现 JS ToString（本挑战文法所需子集）。
func toStringJS(v jsVal) string {
	switch v.kind {
	case jsStr:
		return v.str
	case jsNum:
		return fmtJSNumber(v.num)
	case jsBool:
		if v.num == 1 {
			return "true"
		}
		return "false"
	case jsArr:
		parts := make([]string, len(v.arr))
		for i, item := range v.arr {
			if item.kind == jsNull || item.kind == jsArr || item.kind == jsObj {
				parts[i] = "" // JS: null/undefined 在数组 join 中为空串
				continue
			}
			parts[i] = toStringJS(item)
		}
		return strings.Join(parts, ",")
	case jsObj:
		return "[object Object]"
	case jsNull:
		return "null"
	}
	return ""
}

// fmtJSNumber 按 JS 规则输出数字：整型不带小数点。
func fmtJSNumber(f float64) string {
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}
