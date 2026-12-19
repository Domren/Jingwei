package scanner

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
)

//go:embed fpdata/service_banners.json
var serviceBannerJSON []byte

// serviceBannerMaxBytes 限制参与匹配的 banner 长度。被动 banner 通常只有几十到
// 几百字节，超长的大概率是二进制协议转储，对产品识别没有帮助，只会白烧正则。
const serviceBannerMaxBytes = 1024

type serviceBannerRule struct {
	Name  string `json:"name"`
	Regex string `json:"regex"`
	Ports string `json:"ports"`
}

type serviceBannerLibrary struct {
	// Version 用 any：上游库版本字段可能是字符串也可能是数字，类型不符会让整个库
	// unmarshal 失败、几千条规则静默消失。这个字段不参与匹配，容错比严格重要。
	Version    any                 `json:"version"`
	Source     string              `json:"source"`
	TotalRules int                 `json:"total_rules"`
	Rules      []serviceBannerRule `json:"rules"`
}

// compiledBannerRule 是一条编译好的 banner 规则。
// lit 是该正则匹配时必然出现的字面量（没有则为空）：先用它做一次 strings.Contains，
// 再跑完整正则。近四千条规则全量跑一遍太贵，多数 banner 一条都命中不了，
// 预筛能把绝大多数规则在纳秒级排除掉。
type compiledBannerRule struct {
	name string
	re   *regexp.Regexp
	lit  string
	fold bool // lit 需要忽略大小写匹配
}

var (
	serviceBannerOnce  sync.Once
	serviceBannerRules []compiledBannerRule
)

// loadServiceBannerRules 编译被动 banner 规则库。
// 单条规则编译失败就跳过：来源是 nmap 风格正则，个别条目用了 RE2 不支持的构造，
// 为一条坏规则丢掉整个库不划算。
func loadServiceBannerRules() []compiledBannerRule {
	serviceBannerOnce.Do(func() {
		var lib serviceBannerLibrary
		if err := json.Unmarshal(serviceBannerJSON, &lib); err != nil {
			return
		}
		out := make([]compiledBannerRule, 0, len(lib.Rules))
		for _, r := range lib.Rules {
			name := strings.TrimSpace(r.Name)
			if name == "" || r.Regex == "" {
				continue
			}
			re, err := regexp.Compile(r.Regex)
			if err != nil {
				continue
			}
			lit, fold := requiredLiteral(r.Regex)
			out = append(out, compiledBannerRule{name: name, re: re, lit: lit, fold: fold})
		}
		serviceBannerRules = out
	})
	return serviceBannerRules
}

// identifyBannerProduct 用被动 banner 识别具体产品，识别不出返回空串。
//
// 匹配前把 banner 按字节映射成 latin-1 字符串：来源规则用 \xNN 写二进制协议应答，
// Go 正则里的 \xff 是码点 U+00FF 而不是字节 0xFF，直接拿原始 string 匹配会漏掉
// 所有二进制特征。
func identifyBannerProduct(banner []byte) string {
	if len(banner) == 0 {
		return ""
	}
	if len(banner) > serviceBannerMaxBytes {
		banner = banner[:serviceBannerMaxBytes]
	}
	text := latin1String(banner)
	lower := ""
	for _, r := range loadServiceBannerRules() {
		if r.lit != "" {
			if r.fold {
				if lower == "" {
					lower = strings.ToLower(text)
				}
				if !strings.Contains(lower, strings.ToLower(r.lit)) {
					continue
				}
			} else if !strings.Contains(text, r.lit) {
				continue
			}
		}
		if r.re.MatchString(text) {
			return r.name
		}
	}
	return ""
}

// latin1String 把每个字节映射成同值码点，使 \xNN 形式的正则能匹配原始字节。
func latin1String(b []byte) string {
	buf := make([]byte, 0, len(b)*2)
	for _, c := range b {
		// 0x00-0x7F 单字节；0x80-0xFF 编成两字节 UTF-8（U+0080-U+00FF）。
		if c < 0x80 {
			buf = append(buf, c)
			continue
		}
		buf = append(buf, 0xC0|(c>>6), 0x80|(c&0x3F))
	}
	return string(buf)
}

// requiredLiteral 从正则里提取一段「匹配时必然出现」的字面量，用于快速预筛。
// 提取不到就返回空串，调用方退化为直接跑正则——预筛只是优化，不能改变匹配结果。
func requiredLiteral(pattern string) (string, bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", false
	}
	return requiredLiteralOf(re)
}

func requiredLiteralOf(re *syntax.Regexp) (string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return "", false
		}
		return string(re.Rune), re.Flags&syntax.FoldCase != 0

	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return requiredLiteralOf(re.Sub[0])
		}

	case syntax.OpPlus:
		// a+ 里 a 至少出现一次，是必需的。
		if len(re.Sub) == 1 {
			return requiredLiteralOf(re.Sub[0])
		}

	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return requiredLiteralOf(re.Sub[0])
		}

	case syntax.OpConcat:
		// 取各段里最长的必需字面量：任一段的必需字面量对整体都是必需的。
		best, bestFold := "", false
		for _, sub := range re.Sub {
			lit, fold := requiredLiteralOf(sub)
			if len(lit) > len(best) {
				best, bestFold = lit, fold
			}
		}
		return best, bestFold
	}
	// OpAlternate / OpStar / OpQuest / OpCharClass / OpAnyChar 等都没有必需字面量。
	return "", false
}
