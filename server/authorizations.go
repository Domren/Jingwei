package server

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
)

// 客户授权清单（F4）。规则语法与范围匹配保持最小一致：
//   - CIDR（10.0.0.0/8）与裸 IP：按网络/地址匹配；
//   - 域名：精确匹配，或以点开头的后缀（.corp.com 只匹配子域）；
//   - 裸域名 corp.com 同时匹配自身与 *.corp.com——客户的授权清单通常就这么写。
//
// 排除项优先于包含项：命中任一条排除即视为该授权不覆盖这个目标。

// looksLikeAssetTarget 判断一个授权条目是否是可解析的资产标识。
//
// 授权清单回答的是「哪些主机在范围内」，所以条目只能是 IP、CIDR、域名或
// 通配域名。机构名称（尤其是中文全称）不在这个集合里——它既不能做字符串
// 匹配，也无法反推出资产，录进去等于没有授权。
func looksLikeAssetTarget(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	if ip := net.ParseIP(s); ip != nil {
		return true
	}
	// 域名/主机名：只允许 ASCII，且不含空白与路径符号。
	for _, r := range s {
		if r > 127 {
			return false // 中文等非 ASCII 一律拒绝
		}
	}
	if strings.ContainsAny(s, " \t/\\?:@") {
		return false
	}
	return true
}

// firstInvalidAssetTarget 返回第一个不符合格式的条目；全部合法时 ok 为 true。
func firstInvalidAssetTarget(items []string) (bad string, ok bool) {
	for _, t := range items {
		if !looksLikeAssetTarget(t) {
			return t, false
		}
	}
	return "", true
}

func authorizationRuleMatches(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	host = strings.ToLower(strings.TrimSpace(host))
	if pattern == "" || host == "" {
		return false
	}
	if _, _, err := net.ParseCIDR(pattern); err == nil {
		_, ipnet, _ := net.ParseCIDR(pattern)
		if ip := net.ParseIP(host); ip != nil {
			return ipnet.Contains(ip)
		}
		return false
	}
	// 通配子域：*.example.com 覆盖 a.example.com、a.b.example.com，
	// 但**不**覆盖 example.com 本身——根域通常要单独授权，
	// 客户合同里写的也多是「其子域名」。
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:])
	}
	if ip := net.ParseIP(pattern); ip != nil {
		return host == pattern
	}
	if strings.HasPrefix(pattern, ".") {
		return strings.HasSuffix(host, pattern)
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

// authorizationAllows 报告 host 是否落在某条有效授权内（且不被其排除）。
func authorizationAllows(auths []*db.Authorization, host string) bool {
	for _, a := range auths {
		excluded := false
		for _, ex := range a.Exclusions {
			if authorizationRuleMatches(ex, host) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		for _, target := range a.Targets {
			if authorizationRuleMatches(target, host) {
				return true
			}
		}
	}
	return false
}

// authorizationSummary 给拒绝原因用：列出有效授权的名字与时间窗。
func authorizationSummary(auths []*db.Authorization) string {
	parts := make([]string, 0, len(auths))
	for _, a := range auths {
		window := "长期"
		if a.EndsAt != nil {
			window = "至 " + a.EndsAt.Format("2006-01-02")
		}
		parts = append(parts, fmt.Sprintf("%s（%s）", a.Name, window))
	}
	if len(parts) > 6 {
		parts = append(parts[:6], "…")
	}
	return strings.Join(parts, "、")
}

// ---- HTTP ----------------------------------------------------------------

func (s *Server) listAuthorizations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListAuthorizations(atoiDefault(r.URL.Query().Get("limit"), 200))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"authorizations": list})
}

func (s *Server) createAuthorization(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Name       string   `json:"name"`
		Targets    []string `json:"targets"`
		Exclusions []string `json:"exclusions"`
		StartsAt   string   `json:"starts_at"`
		EndsAt     string   `json:"ends_at"`
		Enabled    *bool    `json:"enabled"`
		Note       string   `json:"note"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	// targets 是资产标识，不是机构名称：中文单位名永远匹配不上请求里的 host，
	// 录进去只会让人以为「已授权」，实际一条都放行不了。这里直接拒掉并说明格式。
	if bad, ok := firstInvalidAssetTarget(req.Targets); !ok {
		writeErr(w, 400, fmt.Sprintf("授权目标 %q 不是资产标识；请填域名（example.com、*.example.com）、IP 或 CIDR 网段，不要填单位名称", bad))
		return
	}
	if bad, ok := firstInvalidAssetTarget(req.Exclusions); !ok {
		writeErr(w, 400, fmt.Sprintf("排除项 %q 不是资产标识；请填域名、IP 或 CIDR 网段", bad))
		return
	}
	in := db.AuthorizationInput{Name: req.Name, Targets: req.Targets, Exclusions: req.Exclusions,
		Enabled: enabled, Note: req.Note}
	parse := func(v string) (*time.Time, error) {
		v = strings.TrimSpace(v)
		if v == "" {
			return nil, nil
		}
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			return nil, errors.New("时间格式应为 YYYY-MM-DD：" + v)
		}
		return &t, nil
	}
	var err error
	if in.StartsAt, err = parse(req.StartsAt); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if in.EndsAt, err = parse(req.EndsAt); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	authz, err := pg.CreateAuthorization(in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.invalidateGuardAuthorizations()
	writeJSON(w, 200, authz)
}

func (s *Server) deleteAuthorization(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "授权编号无效")
		return
	}
	okDel, err := pg.DeleteAuthorization(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !okDel {
		writeErr(w, 404, "授权不存在")
		return
	}
	s.invalidateGuardAuthorizations()
	writeJSON(w, 200, map[string]any{"deleted": true})
}
