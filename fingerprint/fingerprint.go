// Package fingerprint 提供基于 finger.yaml（ARL/fofa 方言）的资产指纹匹配。
//
// 规则形状：family -> [{id,name,vendor,rule:[ `title="xx"`, `body="yy" && header="zz"` ]}]
// 条件支持 && / || / ! / 括号，字段 body/header/title/status/banner/icon_hash。
// icon_hash 同时接受 MMH3(int32) 与 MD5(hex)。
package fingerprint

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Rule struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Family string   `json:"family"`
	Vendor string   `json:"vendor"`
	Rule   []string `json:"rule"`
}

type Input struct {
	Body     string
	Header   string
	Title    string
	Status   string
	IconMMH3 string
	IconMD5  string
}

type Observation struct {
	RuleID    string
	Product   string
	Version   string
	Family    string
	Locations []string
	Evidence  string
}

type yamlEntry struct {
	ID          string        `yaml:"id"`
	Name        interface{}   `yaml:"name"`
	Vendor      interface{}   `yaml:"vendor"`
	Description interface{}   `yaml:"description"`
	Rule        []interface{} `yaml:"rule"`
	Path        interface{}   `yaml:"path"`
	Extract     []interface{} `yaml:"extract"`
}

func yamlText(v interface{}) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []interface{}:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		return strings.Join(parts, " ")
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

func ParseYAML(raw []byte) ([]Rule, error) {
	var doc map[string][]yamlEntry
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]Rule, 0, 10000)
	for family, entries := range doc {
		for _, e := range entries {
			conds := make([]string, 0, len(e.Rule))
			for _, c := range e.Rule {
				switch v := c.(type) {
				case string:
					conds = append(conds, v)
				case map[string]interface{}:
					if r, ok := v["regex"]; ok {
						switch s := r.(type) {
						case string:
							conds = append(conds, "regex="+s)
						case []interface{}:
							for _, item := range s {
								if t, ok := item.(string); ok {
									conds = append(conds, "regex="+t)
								}
							}
						}
					}
				}
			}
			if strings.TrimSpace(e.ID) == "" || len(conds) == 0 {
				continue
			}
			product := yamlText(e.Name)
			if product == "" {
				product = yamlText(e.Vendor)
			}
			out = append(out, Rule{ID: e.ID, Name: product, Family: family, Vendor: yamlText(e.Vendor), Rule: conds})
		}
	}
	return out, nil
}

// Match 返回所有命中的规则观察；一条规则内多个条件按 OR 处理
// （finger.yaml 里规则数组的多条通常是等价的命中写法）。
func Match(rules []Rule, in Input) []Observation {
	out := make([]Observation, 0, 8)
	for _, r := range rules {
		if obs, ok := matchRule(r, in); ok {
			out = append(out, obs)
		}
	}
	return out
}

func matchRule(r Rule, in Input) (Observation, bool) {
	obs := Observation{RuleID: r.ID, Product: r.Name, Family: r.Family}
	for _, cond := range r.Rule {
		loc, ev, ok := evalExpr(cond, in)
		if ok {
			obs.Locations = appendUnique(obs.Locations, loc...)
			if obs.Evidence == "" {
				obs.Evidence = ev
			}
		}
	}
	if len(obs.Locations) == 0 {
		return obs, false
	}
	parts := strings.Fields(obs.Product)
	if len(parts) > 1 {
		last := parts[len(parts)-1]
		if versionLike.MatchString(last) {
			obs.Version = last
			obs.Product = strings.Join(parts[:len(parts)-1], " ")
		}
	}
	return obs, true
}

func appendUnique(dst []string, vals ...string) []string {
	for _, v := range vals {
		if v == "" {
			continue
		}
		found := false
		for _, d := range dst {
			if d == v {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, v)
		}
	}
	return dst
}

var versionLike = regexp.MustCompile(`^\d+(\.\d+){0,3}([-+][0-9A-Za-z._-]+)?$`)

// 极简 ARL 表达式递归下降解析：or → and → atom。
type exprParser struct {
	s    string
	pos  int
	in   Input
	locs []string
	ev   string
}

func evalExpr(s string, in Input) ([]string, string, bool) {
	p := &exprParser{s: s, in: in}
	ok := p.parseOr()
	return p.locs, p.ev, ok
}

func (p *exprParser) skip() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *exprParser) eat(tok string) bool {
	p.skip()
	if strings.HasPrefix(p.s[p.pos:], tok) {
		p.pos += len(tok)
		return true
	}
	return false
}

func (p *exprParser) parseOr() bool {
	v := p.parseAnd()
	for p.eat("||") {
		if p.parseAnd() {
			v = true
		}
	}
	return v
}

func (p *exprParser) parseAnd() bool {
	v := p.parseAtom()
	for p.eat("&&") {
		if !p.parseAtom() {
			v = false
		}
	}
	return v
}

func (p *exprParser) parseAtom() bool {
	p.skip()
	if p.eat("(") {
		v := p.parseOr()
		p.eat(")")
		return v
	}
	neg := p.eat("!")
	p.skip()
	start := p.pos
	for p.pos < len(p.s) && isIdent(p.s[p.pos]) {
		p.pos++
	}
	field := strings.ToLower(p.s[start:p.pos])
	p.skip()
	op := ""
	if p.eat("==") {
		op = "=="
	} else if p.eat("!=") {
		op = "!="
	} else if p.eat("=") {
		op = "="
	}
	if field == "" || op == "" {
		return false
	}
	value := p.readQuoted()
	if value == "" {
		return false
	}
	hit := p.compare(field, op, value)
	if neg {
		hit = !hit
	}
	if hit {
		p.locs = appendUnique(p.locs, field)
		if p.ev == "" {
			p.ev = field + op + value
		}
	}
	return hit
}

func isIdent(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func (p *exprParser) readQuoted() string {
	p.skip()
	if p.pos >= len(p.s) || p.s[p.pos] != '"' {
		return ""
	}
	p.pos++
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '\\' && p.pos+1 < len(p.s) {
			b.WriteByte(p.s[p.pos+1])
			p.pos += 2
			continue
		}
		if c == '"' {
			p.pos++
			break
		}
		b.WriteByte(c)
		p.pos++
	}
	return b.String()
}

func (p *exprParser) compare(field, op, value string) bool {
	var hay string
	switch field {
	case "body":
		hay = p.in.Body
	case "header", "banner":
		hay = p.in.Header
	case "title":
		hay = p.in.Title
	case "status":
		hay = p.in.Status
	case "icon_hash":
		got := p.in.IconMMH3
		if len(value) == 32 {
			got = p.in.IconMD5
		}
		return got != "" && strings.EqualFold(got, value)
	case "regex":
		re, err := regexp.Compile("(?i)" + value)
		return err == nil && (re.MatchString(p.in.Body) || re.MatchString(p.in.Header))
	default:
		return false
	}
	needle := strings.ToLower(strings.TrimSpace(value))
	text := strings.ToLower(hay)
	switch op {
	case "==":
		return strings.EqualFold(strings.TrimSpace(hay), needle)
	case "!=":
		return !strings.Contains(text, needle)
	default:
		return strings.Contains(text, needle)
	}
}

// Mmh3Hash32 返回 fofa 风格的 signed int32 murmur3 hash（favicon 指纹）。
func Mmh3Hash32(data []byte) string {
	const (
		c1 = 0xcc9e2d51
		c2 = 0x1b873593
	)
	h := uint32(0)
	n := len(data) / 4
	for i := 0; i < n; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}
	tail := data[n*4:]
	var k uint32
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return strconv.FormatInt(int64(int32(h)), 10)
}
