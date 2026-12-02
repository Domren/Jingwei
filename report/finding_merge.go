package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Domren/jingwei/db"
)

// R18 · 导出侧的归并：按「类 + 主机 + 接口族」把同一根因的多条 finding
// 合成一条，取最高严重度，其余条目作为证据保留可展开。
//
// 为什么要在这一层再做一次（落库层已经有了推导 key）：
//   - 落库层管的是「新写入时不再产生重复」，但存量数据里已经有 #25(high) 与
//     #28(critical) 这种「同接口两级证据」——它们各有自己的 dedupe_key，
//     在报告里必须合成一条，否则客户会认为我们在凑数（§4.4 ③）；
//   - 导出是交付物，口径必须与展示一致，两边都走这一个函数。
//
// 归并单元的边界（与 db.DeriveFindingIdentity 同口径）：
//   - 类：findingClassKey 的族（rce/xss/sqli/…）；
//   - 主机：POC 与证据里出现的全部 host:port（链式发现因此不会被拆开）；
//   - 接口族：URL 路径的资源根（/arcgis/admin）。
//
// 刻意保守：宁可不合并，也不要错误合并。证据数、-bound 资产数、严重度都必须
// 在合并后可见，否则合并就成了掩盖信息。

// FindingGroup 是一条（可能由多条原始条目合并成的）交付条目。
type FindingGroup struct {
	// Primary 是合并后代表这一组的那条（严重度最高的那条，同级取最早）。
	Primary *db.DBFinding
	// Members 是组内全部原始条目（含 Primary），按严重度降序。
	Members []*db.DBFinding
	// Severity 是组内的最高严重度。
	Severity string
	// AssetIDs 是组内所有条目 asset_ids 的并集（去重排序）。
	AssetIDs []int64
}

// Merged 表示这一组是否由多条合成（>1 时为真，导出时标注「已合并 N 条证据」）。
func (g FindingGroup) Merged() bool { return len(g.Members) > 1 }

// MergeFindingsForDelivery 把一批 finding 归并成交付条目。
//
// 返回的顺序与 sortFindingsForExport 一致（严重度降序、再按时间倒序），
// 所以调用方不需要再排一次。
func MergeFindingsForDelivery(fs []*db.DBFinding) []FindingGroup {
	if len(fs) == 0 {
		return nil
	}
	// 用「类 + 主机集合 + 接口族」做分组键。键的构造与 db 层同源，
	// 保证「库里判定为同一条」的在这里也一定同组。
	buckets := map[string][]*db.DBFinding{}
	order := []string{}
	for _, f := range fs {
		if f == nil {
			continue
		}
		key := deliveryGroupKey(f)
		if _, ok := buckets[key]; !ok {
			order = append(order, key)
		}
		buckets[key] = append(buckets[key], f)
	}

	out := make([]FindingGroup, 0, len(order))
	for _, key := range order {
		members := buckets[key]
		// 组内排序：严重度降序，同级按时间正序（最早发现的那条当代表）。
		sort.SliceStable(members, func(i, j int) bool {
			ri, rj := sevRank[members[i].Severity], sevRank[members[j].Severity]
			if ri != rj {
				return ri < rj
			}
			return members[i].CreatedAt.Before(members[j].CreatedAt)
		})
		g := FindingGroup{Primary: members[0], Members: members, Severity: members[0].Severity}
		// 资产并集：链式发现的第二个主机也要出现在交付条目里。
		seen := map[int64]bool{}
		for _, m := range members {
			for _, id := range m.AssetIDs {
				if id <= 0 || seen[id] {
					continue
				}
				seen[id] = true
				g.AssetIDs = append(g.AssetIDs, id)
			}
		}
		sort.Slice(g.AssetIDs, func(i, j int) bool { return g.AssetIDs[i] < g.AssetIDs[j] })
		out = append(out, g)
	}
	// 组间排序与单条导出一致。
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := sevRank[out[i].Severity], sevRank[out[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return out[i].Primary.CreatedAt.After(out[j].Primary.CreatedAt)
	})
	return out
}

// CollapseForDelivery 把合并后的组压成「一条代表 + 合并说明」，供正文逐条
// 渲染的报告使用：同一根因的多条上报只占一节，但组成员编号全部保留在摘要
// 开头，读者仍能顺着编号回到原始条目，信息不丢。
//
// 返回值顺序与 MergeFindingsForDelivery 一致，调用方不必再排。
func CollapseForDelivery(fs []*db.DBFinding) []*db.DBFinding {
	groups := MergeFindingsForDelivery(fs)
	out := make([]*db.DBFinding, 0, len(groups))
	for _, g := range groups {
		if g.Primary == nil {
			continue
		}
		if !g.Merged() {
			out = append(out, g.Primary)
			continue
		}
		// 复制一份再改摘要：Primary 仍被分类表和成员列表引用，不能就地修改。
		p := *g.Primary
		ids := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			ids = append(ids, fmt.Sprintf("#%d", m.ID))
		}
		p.Summary = fmt.Sprintf("【已合并 %d 条同类上报：%s】%s",
			len(g.Members), strings.Join(ids, "、"), p.Summary)
		out = append(out, &p)
	}
	return out
}

// deliveryGroupKey 构造交付归并键。
//
// 用 dedupe_key 里已有的信息（R18 之后它是「类+主机+接口族」）优先；
// 存量数据里可能是旧格式（含完整 URL），这时按同样规则重新收敛一次。
func deliveryGroupKey(f *db.DBFinding) string {
	// 类族必须与落库身份同源：一律走 db.FindingClassKey，不得另写一份词表。
	class := db.FindingClassKey(f.VulnClass, f.Name)
	if class == "" {
		class = "unknown"
	}
	host, family := splitLegacyDedupeKey(f.DedupeKey)
	if host == "" {
		// 没有 dedupe_key（存量里 61% 是这种）：退回标题归一化 + 资产集合。
		// 只按标题归并是粗的，但比「同一句话出现两遍」强，且不会跨主机误合。
		host = "no-host"
	}
	if family == "" {
		family = deliveryFamilyFromText(f)
	}
	// "补充证据/续报/同族"这类链式上报，dedupe_key 的族常常是 chain:a+b，
	// 与单证据的 /a 不同 —— 收敛到首个模块根后再比较，否则永远合不掉。
	family = collapseFamily(family)
	if host == "no-host" && family == "" {
		// 什么都拿不到：用标题 slug 兜底，至少同名的会合到一起。
		family = "title:" + slugify(findingTitle(f))
	}
	return class + "|" + host + "|" + family
}

// collapseFamily 把接口族收敛到"模块根"，并让 chain:a+b 与单证据 /a 同族。
//
// 2026-12-01 实测：#31（族 /sms）与 #35（族 chain:sms+sms）是同一条存储型 XSS
// 的初报与补证，却因族名不同被判成两个洞；#7/#8/#4（Django DEBUG 泄露）同理。
// 合并过度比漏合并更糟，所以这里只做两种保守收敛：
//   - chain:a+b → /a（只取链的起点，跨接口链本身就是一个洞，见 db.finding_identity.go）
//   - /emp/employeecontract/search → /emp（只保留第一段模块根）
func collapseFamily(family string) string {
	if family == "" {
		return ""
	}
	if strings.HasPrefix(family, "chain:") {
		rest := strings.TrimPrefix(family, "chain:")
		if i := strings.Index(rest, "+"); i > 0 {
			rest = rest[:i]
		}
		family = "/" + rest
	}
	if strings.HasPrefix(family, "name:") || strings.HasPrefix(family, "title:") {
		return family // 名字兜底族已经足够细，再收会误合
	}
	if !strings.HasPrefix(family, "/") {
		return family
	}
	segs := strings.Split(strings.Trim(family, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return ""
	}
	return "/" + segs[0]
}

// splitLegacyDedupeKey 从 dedupe_key 里拆出 (主机, 接口族)。
//
// 兼容三种格式：
//   - 当前（含端口）：agent:<task>:<class>:<host>:<port>:<family>
//     注意 host 本身是 host:port 形式（如 360supplier:8088），所以按冒号切
//     时必须留足段数，不能简单 SplitN(key,":",5)——那样会把 host 切断、
//     端口混进 family，导致同主机同族的两条 key 不同（2026-12-01 实测根因）。
//   - R18 之后：agent:<task>:<class>:<host,host>:<family>
//   - R18 之前：agent:<task>:<class>:<scheme://host/path?params#method>
func splitLegacyDedupeKey(key string) (host, family string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", ""
	}
	parts := strings.Split(key, ":")
	if len(parts) < 5 {
		return "", ""
	}
	// parts[0]=agent, parts[1]=taskID, parts[2]=class，其后是 host[:port] 与 family。
	// 判断哪一段是 host：从 parts[3] 开始，若后续段是纯数字则视为端口并继续，
	// 剩下的最后一段才是 family。
	i := 3
	if i+1 < len(parts) && isNumeric(parts[i+1]) && !strings.Contains(parts[i+1], "://") {
		i++ // parts[i+1] 是端口，host = parts[3]
	}
	hostPart := parts[3]
	familyPart := strings.Join(parts[i+1:], ":")

	// 旧格式：族段是完整 URL（含 ://），host 与路径都在其中。
	if j := strings.Index(familyPart, "://"); j >= 0 {
		_ = j
		full := strings.Join(parts[3:], ":")
		u := full[strings.Index(full, "://")+3:]
		if k := strings.IndexAny(u, "/?#"); k >= 0 {
			return strings.ToLower(u[:k]), normalizeFamily(u[k:])
		}
		return strings.ToLower(u), ""
	}
	return normalizeHostList(hostPart), normalizeFamily(familyPart)
}

func isNumeric(s string) bool {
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

func normalizeHostList(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	hosts := strings.Split(s, ",")
	sort.Strings(hosts)
	return strings.Join(hosts, ",")
}

// normalizeFamily 把 URL 路径收敛到资源根（与 db.resourceRoot 同口径）。
func normalizeFamily(p string) string {
	// 特殊族不是 URL 路径，必须原样保留：chain:a+b / name:xxx / title:xxx。
	// 若在这里给它们加 "/" 前缀，collapseFamily 就无法识别 chain:，
	// #31(/sms) 与 #35(chain:sms+sms) 这类初报+补证将永远合并不掉。
	if strings.HasPrefix(p, "chain:") || strings.HasPrefix(p, "name:") || strings.HasPrefix(p, "title:") {
		return p
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) == 0 || (len(segs) == 1 && segs[0] == "") {
		return ""
	}
	if i := strings.LastIndex(segs[len(segs)-1], "."); i > 0 {
		segs[len(segs)-1] = segs[len(segs)-1][:i]
	}
	if len(segs) <= 2 {
		return "/" + strings.Join(segs, "/")
	}
	keep := len(segs) - 1
	if keep > 2 {
		keep = 2
	}
	return "/" + strings.Join(segs[:keep], "/")
}

// deliveryFamilyFromText 在没有 URL 信息时，从标题里取接口线索（如 /api/back）。
func deliveryFamilyFromText(f *db.DBFinding) string {
	for _, text := range []string{f.Name, f.VulnClass, f.Summary} {
		for _, tok := range strings.Fields(text) {
			if strings.HasPrefix(tok, "/") && strings.Count(tok, "/") >= 1 {
				return normalizeFamily(tok)
			}
		}
	}
	return ""
}

// slugify 同 db 层的 normalizeIdentityName：按 rune 截断，不按字节
// （按字节切中文会产生非法 UTF-8，落库直接失败）。
func slugify(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r > 0x7f {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if rs := []rune(out); len(rs) > 64 {
		out = string(rs[:64])
	}
	return out
}
