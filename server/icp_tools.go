package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/icpquery"
	"github.com/Domren/jingwei/intercept"
)

// ICP 备案资产测绘：对话/任务里出现企业名称 → 自动查询工信部备案系统
// （beian.miit.gov.cn）→ 备案域名写入资产与企业范围，成为任务的种子目标。
//
// 能力分两层：
//  1. query_icp agent 工具：LLM 在对话/任务里看到企业名可主动调用；
//  2. 预扫回退：任务目标只写了企业名称（解析不出 host/IP）时，预扫自动做
//     ICP 查询，把备案域名当作种子目标，走完整的「资产发现 + POC 初筛」链路。
//
// 前置条件：备案系统应用层是点选验证码，需要外部 OCR 服务（setting icp_ocr_url，
// 形如 POST {"image":"<base64>","tip":"..."} → {"points":[{"x":..,"y":..}]}）。
// 未配置时查询如实报错，不会静默返回空结果。

// settingICPOCRURL 是点选验证码外部 OCR 服务的地址设置。
const settingICPOCRURL = "icp_ocr_url"

// icpOCRURL 读外部 OCR 服务地址（空=未配置）。
func icpOCRURL(pg *db.DB) string {
	if pg == nil {
		return ""
	}
	v, _, _ := pg.GetSetting(settingICPOCRURL)
	return strings.TrimSpace(v)
}

// icpQueryCacheTTL 是同一企业名称查询结果的缓存时长（频控友好）。
const icpQueryCacheTTL = 10 * time.Minute

// icpMaxCompaniesPerText 单条任务文本里最多提取/查询的企业数（备案查询限速）。
const icpMaxCompaniesPerText = 3

// icpQueryCache 缓存企业 → 备案结果；进程级（单 Server 实例）。查询本身由
// icpQueryMu 串行——工信部公共查询限速，并发只会被 429 拒掉。
var (
	icpQueryMu    sync.Mutex   // 串行化真实查询（备案系统频控）
	icpCacheMu    sync.RWMutex // 保护 icpQueryCache：查询在锁外读缓存，必须独立加锁
	icpQueryCache = map[string]icpCacheEntry{}
)

type icpCacheEntry struct {
	at  time.Time
	res *icpquery.QueryResult
	err string
}

// reCompanyName 从自由文本提取企业名称（含中文全称与常见机构后缀）。
var reCompanyName = regexp.MustCompile(`[\p{Han}（）()A-Za-z0-9·&]{2,60}?(?:有限公司|股份有限公司|集团公司|集团|公司|银行|大学|学院|学校|医院|研究院|研究所|事务所|合作社|基金会|协会)`)

// 自由文本里的企业名前面常带动词/介词（「对XX有限公司」「查询XX公司」），
// 正则会从这些字开始匹配，导致拿到的名字根本查不到备案。先剥掉这类前缀。
func trimCompanyPrefix(name string) string {
	prefixes := []string{"关于", "查询", "搜索", "检索", "对", "给", "为", "向", "从", "把", "和", "与", "及", "查"}
	for {
		changed := false
		for _, p := range prefixes {
			if strings.HasPrefix(name, p) && len([]rune(name)) > len([]rune(p))+3 {
				name = strings.TrimSpace(strings.TrimPrefix(name, p))
				changed = true
				break
			}
		}
		if !changed {
			return name
		}
	}
}

// extractCompanyNames 从任务描述/目标文本里提取候选企业名称，去重、限数。
func extractCompanyNames(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range reCompanyName.FindAllString(text, -1) {
		name := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m), "的"))
		name = trimCompanyPrefix(name)
		if len([]rune(name)) < 4 { // 过短多半是误命中（如「银行」二字）
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) >= icpMaxCompaniesPerText {
			break
		}
	}
	return out
}

// icpQuery 执行一次备案查询（串行 + 缓存）。proxy 沿用平台全局出口代理。
func (s *Server) icpQuery(ctx context.Context, company string) (*icpquery.QueryResult, error) {
	company = strings.TrimSpace(company)
	if company == "" {
		return nil, fmt.Errorf("企业名称为空")
	}
	if cached, ok := icpLookupCache(company); ok {
		if cached.err != "" {
			return nil, fmt.Errorf("%s", cached.err)
		}
		return cached.res, nil
	}
	// 串行执行：工信部公共查询有严格频控，并发请求会被整批拒绝。
	icpQueryMu.Lock()
	defer icpQueryMu.Unlock()
	// 双检：等锁期间可能已有并发查询落缓存。
	if cached, ok := icpLookupCache(company); ok {
		if cached.err != "" {
			return nil, fmt.Errorf("%s", cached.err)
		}
		return cached.res, nil
	}
	res, qerr := s.icpQueryUncached(ctx, company)
	icpStoreCache(company, res, qerr)
	return res, qerr
}

// icpQueryUncached 实际执行一次查询：真实浏览器优先（TLS/JSL/行为与人工一致），
// 浏览器栈缺失时降级纯 HTTP（点选 OCR 版，需 icp_ocr_url）。
func (s *Server) icpQueryUncached(ctx context.Context, company string) (*icpquery.QueryResult, error) {
	if icpquery.BrowserBeianAvailable() {
		run := icpquery.QueryByUnitBrowser(ctx, company)
		if run.Err == "" && len(run.Records) > 0 {
			return &icpquery.QueryResult{
				Company: company,
				Total:   len(run.Records),
				Records: run.Records,
				Domains: extractRunDomains(run),
				Note:    "真实浏览器查询（beian.miit.gov.cn 公共查询，滑块由平台求解器自动通过）",
			}, nil
		}
		if run.Missing {
			// 浏览器栈缺失 → 走 HTTP 降级（其错误信息会更具体）。
			log.Printf("[icp] 浏览器栈不可用（%v），降级纯 HTTP 查询", run.Err)
		} else if run.Err != "" {
			return nil, fmt.Errorf("浏览器查询失败: %s", run.Err)
		} else if run.NoRecord {
			// 查询成功、接口明确返回空列表 = 该单位确认无 ICP 备案。
			// 这是正常业务结果，不是错误：返回空结果让上层照常落 0 条。
			return &icpquery.QueryResult{
				Company: company,
				Total:   0,
				Records: nil,
				Domains: nil,
				Note:    "该单位未查询到 ICP 备案（工信部公共查询返回空列表，属正常结果）",
			}, nil
		} else {
			return nil, fmt.Errorf("浏览器查询无结果（未拿到接口响应，站点行为可能变化）")
		}
	}
	// ── HTTP 降级路径 ──
	var proxy string
	if s != nil && s.m != nil {
		proxy = s.m.GlobalProxy()
	}
	cli, err := icpquery.NewClient(proxy, 30*time.Second)
	if err != nil {
		return nil, err
	}
	var solver icpquery.CaptchaSolver
	if s != nil && s.m != nil && s.m.pg != nil {
		if ext := icpquery.NewExternalOCRSolver(icpOCRURL(s.m.pg)); ext != nil {
			solver = ext
		}
	}
	beian := icpquery.NewBeianClient(cli, icpquery.DefaultEndpoints, solver)
	return beian.QueryByUnit(ctx, company)
}

// extractRunDomains 从浏览器查询记录中提取目标（详情页「网站域名」未逐条抓取时，
// 用备案号行近似；记录里 siteLicense 形如 浙ICP备17057814号-2）。
func extractRunDomains(run icpquery.BrowserRun) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range run.Records {
		for _, d := range strings.Split(r.SiteDomain, ";") {
			d = strings.TrimSpace(strings.ToLower(d))
			if d != "" && !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

func icpLookupCache(company string) (icpCacheEntry, bool) {
	icpCacheMu.RLock()
	defer icpCacheMu.RUnlock()
	e, ok := icpQueryCache[company]
	if !ok || time.Since(e.at) > icpQueryCacheTTL {
		return icpCacheEntry{}, false
	}
	return e, true
}

func icpStoreCache(company string, res *icpquery.QueryResult, err error) {
	e := icpCacheEntry{at: time.Now(), res: res}
	if err != nil {
		e.err = err.Error()
	}
	icpCacheMu.Lock()
	defer icpCacheMu.Unlock()
	icpQueryCache[company] = e
	if len(icpQueryCache) > 64 { // 粗粒度上限，防长跑进程膨胀
		for k, v := range icpQueryCache {
			if time.Since(v.at) > icpQueryCacheTTL {
				delete(icpQueryCache, k)
			}
		}
	}
}

// icpPersistAssets 把备案查询结果落成资产 + 企业范围 + 任务范围，返回域名清单。
// 由 agent 工具与预扫回退共用。
func (s *Server) icpPersistAssets(res *icpquery.QueryResult, taskID int64) (domains []string, registered int) {
	if s == nil || s.m == nil || res == nil || len(res.Records) == 0 {
		return nil, 0
	}
	as := s.m.Assets()
	if as == nil {
		return nil, 0
	}
	rootSeen := map[string]bool{}
	icpSeen := map[string]bool{}
	var scopeLines []string
	for _, rec := range res.Records {
		for _, d := range strings.Split(rec.SiteDomain, ";") {
			d = strings.TrimSpace(strings.ToLower(d))
			if d == "" {
				continue
			}
			root := d
			if r, _ := db.RootDomain(d); r != "" {
				root = r
			}
			if !rootSeen[root] {
				rootSeen[root] = true
				scopeLines = append(scopeLines, root)
				if _, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: root, ICP: rec.MainLicense, TaskID: taskID}); err != nil {
					log.Printf("[icp] 根域 %s 落库失败: %v", root, err)
				} else {
					registered++
				}
			}
			if d != root && !rootSeen["sub:"+d] {
				rootSeen["sub:"+d] = true
				if _, err := as.UpsertSubdomain(db.UpsertSubdomainReq{
					Domain: d, RecordType: "ICP备案", RecordValue: []string{rec.SiteLicense},
					ICP: rec.MainLicense, TaskID: taskID,
				}); err != nil {
					log.Printf("[icp] 子域 %s 落库失败: %v", d, err)
				} else {
					registered++
				}
				domains = append(domains, d)
			} else if d == root {
				domains = append(domains, d)
			}
		}
		if lic := strings.TrimSpace(rec.MainLicense); lic != "" && !icpSeen[lic] {
			icpSeen[lic] = true
			scopeLines = append(scopeLines, lic)
		}
	}
	// 企业范围：备案号 + 根域规则（自动认领命中资产）。失败不阻断资产登记。
	if cs := s.companyStore(); cs != nil && len(scopeLines) > 0 {
		if companyID, _, err := cs.UpsertCompany(res.Company, ""); err == nil {
			added, _, invalid, _ := cs.AddScope(companyID, scopeLines, "工信部ICP备案查询（主办单位名称）")
			if invalid > 0 {
				log.Printf("[icp] 企业 %s 范围 %d 行未识别（已跳过）", res.Company, invalid)
			}
			_ = added
		} else {
			log.Printf("[icp] 创建企业 %s 失败: %v", res.Company, err)
		}
	}
	// 任务范围：备案根域进 auto scope，后续 Guard/覆盖度按它判定。
	if taskID > 0 {
		for root := range rootSeen {
			if strings.HasPrefix(root, "sub:") {
				continue
			}
			_ = as.AddAutoScope(taskID, "root_domain", root, "", "")
		}
	}
	return domains, registered
}

// ── agent 工具 ───────────────────────────────────────────────────────────

// icpTools 暴露给 LLM 的备案查询工具集。
func (s *Server) icpTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolQueryICP()}
}

func (s *Server) toolQueryICP() actool.CoreTool {
	return wrTool("query_icp",
		"资产测绘：按主办单位名称查询工信部 ICP 备案系统（beian.miit.gov.cn 公共查询），返回该单位名下全部备案记录（域名/IP、备案号、审核时间），并把备案目标自动写入资产库、创建企业与其资产范围、纳入当前任务测试范围。当对话或任务里出现企业名称而缺少具体域名/IP 时调用本工具。支持批量：传 companies 数组一次查多家（受工信部频控，内部串行执行、每家间隔数秒，单次最多 10 家）。实现为真实浏览器驱动（Chromium：JSL WAF、滑块验证码均自动通过，与人工查询一致）；浏览器栈缺失时降级纯 HTTP（需配置 icp_ocr_url）。查询结果有 10 分钟缓存。",
		objSchema(map[string]any{
			"company":   strParam("主办单位完整名称（单个查询）"),
			"companies": strArrayParam("主办单位完整名称列表（批量查询，最多 10 家；与 company 二选一）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Company   string   `json:"company"`
				Companies []string `json:"companies"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数格式错误: " + err.Error()), nil
			}
			names := make([]string, 0, len(a.Companies)+1)
			if c := strings.TrimSpace(a.Company); c != "" {
				names = append(names, c)
			}
			for _, c := range a.Companies {
				if c = strings.TrimSpace(c); c != "" {
					names = append(names, c)
				}
			}
			if len(names) == 0 {
				return actool.Errorf("company 或 companies 至少提供一个"), nil
			}
			if len(names) > 10 {
				return actool.Errorf(fmt.Sprintf("批量上限 10 家（本次 %d），请分批调用", len(names))), nil
			}
			for _, c := range names {
				if len([]rune(c)) < 4 {
					return actool.Errorf(fmt.Sprintf("企业名称「%s」过短，请使用完整工商名称", c)), nil
				}
			}
			taskID := intercept.TaskIDFromContext(ctx)
			results := make([]map[string]any, 0, len(names))
			var firstErr string
			for i, company := range names {
				if i > 0 {
					// 批量节奏：工信部频控下连续快查会被整批拒绝（实测）。
					select {
					case <-ctx.Done():
						results = append(results, map[string]any{"company": company, "error": "已取消"})
						continue
					case <-time.After(6 * time.Second):
					}
				}
				res, err := s.icpQuery(ctx, company)
				if err != nil {
					firstErr = fmt.Sprintf("%v", err)
					// 任务/对话里查过的企业同样要留痕，否则 ICP 页历史只剩 UI 查的那几条。
					s.icpRecord(company, nil, nil, 0, "tool", taskID, err)
					results = append(results, map[string]any{"company": company, "error": firstErr})
					continue
				}
				domains, registered := s.icpPersistAssets(res, taskID)
				s.icpRecord(company, res, domains, registered, "tool", taskID, nil)
				item := map[string]any{
					"company":    res.Company,
					"total":      res.Total,
					"no_record":  res.Total == 0,
					"domains":    domains,
					"registered": registered,
					"records":    res.Records,
				}
				if res.Note != "" {
					item["note"] = res.Note
				}
				results = append(results, item)
			}
			out := map[string]any{"queried": len(names), "results": results}
			if len(names) == 1 && firstErr == "" {
				// 单个查询保持原返回形状（对话里 LLM 直接读顶层字段）。
				r := results[0]
				for k, v := range r {
					out[k] = v
				}
				delete(out, "results")
			}
			if taskID > 0 {
				out["task_scope_added"] = true
			}
			return jsonResult(out)
		})
}

// ── HTTP 端点（UI/校准用）────────────────────────────────────────────────

// icpQueryHandler POST /api/icp/query {"company":"XX有限公司"}
// 直接发起一次备案查询并落资产（不带任务上下文）。也用于协议校准验证。
func (s *Server) icpQueryHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	var req struct {
		Company string `json:"company"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	company := strings.TrimSpace(req.Company)
	if company == "" {
		writeErr(w, 400, "company 不能为空")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, err := s.icpQuery(ctx, company)
	if err != nil {
		// 失败也留痕：页面上要能看到"这家查过、这次失败了、可以重试"，
		// 而不是刷新之后连查过什么都找不到。
		s.icpRecord(company, nil, nil, 0, "ui", 0, err)
		writeErr(w, 502, "ICP 备案查询失败: "+err.Error())
		return
	}
	domains, registered := s.icpPersistAssets(res, 0)
	s.icpRecord(company, res, domains, registered, "ui", 0, nil)
	writeJSON(w, 200, map[string]any{
		"company":    res.Company,
		"total":      res.Total,
		"no_record":  res.Total == 0, // 明确区分「确认无备案」与查询失败
		"domains":    domains,
		"registered": registered,
		"records":    res.Records,
		"note":       res.Note,
	})
}

// saveICPQueryRecord 把一次查询留痕到 icp_queries；失败只记日志，不影响查询本身。
func (s *Server) saveICPQueryRecord(rec *db.ICPQueryRecord) {
	if s == nil || s.m == nil || rec == nil {
		return
	}
	pg := s.m.PG()
	if pg == nil {
		return
	}
	if err := pg.SaveICPQuery(rec); err != nil {
		log.Printf("[icp] 查询留痕失败: %v", err)
	}
}

// icpRecord 把一次备案查询（成功或失败）留痕到 icp_queries，带上来源与任务号。
//
// 2026-12-08：此前只有 UI 的两个端点写留痕，任务预扫（icpSeedTargets）与对话工具
// query_icp 只落资产、不写留痕——于是「任务里查了几百家企业，ICP 页历史一条没有」。
// 现在四个入口（ui / tool / prescan / batch）统一走这里，库里是完整事实。
func (s *Server) icpRecord(company string, res *icpquery.QueryResult, domains []string,
	registered int, source string, taskID int64, qerr error) {
	rec := &db.ICPQueryRecord{Company: company, Source: source, TaskID: taskID}
	if qerr != nil {
		rec.Error = qerr.Error()
		s.saveICPQueryRecord(rec)
		return
	}
	if res == nil {
		return
	}
	rec.QueryName = res.Company
	rec.Total = res.Total
	rec.NoRecord = res.Total == 0
	rec.Domains = domains
	rec.Registered = registered
	rec.Note = res.Note
	if b, mErr := json.Marshal(res.Records); mErr == nil && len(res.Records) > 0 {
		rec.Records = b
	}
	s.saveICPQueryRecord(rec)
}

// icpQueriesHandler GET /api/icp/queries?page=1&page_size=50
// 回放历史查询（每家企业取最新一条，新的在前），分页返回；不设总数上限。
func (s *Server) icpQueriesHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.PG() == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	page, pageSize := 1, 50
	q := r.URL.Query()
	if v := strings.TrimSpace(q.Get("page")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			page = n
		}
	}
	if v := strings.TrimSpace(q.Get("page_size")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			pageSize = n
		}
	}
	items, total, err := s.m.PG().ListICPQueriesPage(page, pageSize, strings.TrimSpace(q.Get("result")), strings.TrimSpace(q.Get("search")))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize,
		"result": strings.TrimSpace(q.Get("result")),
	})
}

// icpExportHandler GET /api/icp/export?result=&company=&limit=
//
// 导出 ICP 历史查询为 CSV（下载）。与页面上「历史查询」同源（每企业最新一条），
// 每个备案域名一行，无备案/失败的企业也各占一行，便于核对全量名单。
// result: record(有备案) / no_record(无备案) / error(失败) / 空(全部)。
func (s *Server) icpExportHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.PG() == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	limit := 20000
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 50000 {
			limit = n
		}
	}
	recs, err := s.m.PG().ListICPQueriesAll(strings.TrimSpace(q.Get("result")), strings.TrimSpace(q.Get("search")), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	name := "ICP备案查询_" + time.Now().Format("20060102_150405") + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	w.Header().Set("Cache-Control", "no-store")

	// UTF-8 BOM：Excel 双击打开不乱码。
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})
	cw := csv.NewWriter(w)
	defer cw.Flush()
	_ = cw.Write([]string{"企业名称", "查询状态", "网站域名", "网站备案号", "主体备案号", "主办单位性质", "更新时间", "是否入资产", "查询来源", "查询时间"})

	for _, rec := range recs {
		state := "无备案"
		if strings.TrimSpace(rec.Error) != "" {
			state = "查询失败"
		}
		var items []struct {
			UnitNature  string `json:"unitNature"`
			SiteLicense string `json:"siteLicense"`
			SiteDomain  string `json:"siteDomain"`
			MainLicense string `json:"mainLicense"`
			UpdateDate  string `json:"updateDate"`
		}
		if len(rec.Records) > 0 {
			_ = json.Unmarshal(rec.Records, &items)
		}
		if len(items) > 0 {
			state = "有备案"
		}
		registered := "否"
		if rec.Registered > 0 {
			registered = "是"
		}
		if len(items) == 0 {
			_ = cw.Write([]string{rec.Company, state, "", "", "", "", "", "", rec.Source, rec.CreatedAt})
			continue
		}
		for _, it := range items {
			_ = cw.Write([]string{rec.Company, state, it.SiteDomain, it.SiteLicense,
				it.MainLicense, it.UnitNature, it.UpdateDate, registered, rec.Source, rec.CreatedAt})
		}
	}
}

// icpQueryBatchHandler POST /api/icp/query-batch {"companies":[...],"concurrency":3}
//
// ICP 单查一次 8~50 秒，串行跑几千家太慢。这里把一批企业分给 concurrency 个独立
// 浏览器会话并发查（默认 3，上限 4）：每个会话独立进程、独立 cookie，互不影响频控，
// 结果一律落资产与 icp_queries 留痕，返回逐家结果。
func (s *Server) icpQueryBatchHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Companies   []string `json:"companies"`
		Concurrency int      `json:"concurrency"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	seen := map[string]bool{}
	comps := make([]string, 0, len(req.Companies))
	for _, c := range req.Companies {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		comps = append(comps, c)
		if len(comps) >= 60 {
			break
		}
	}
	if len(comps) == 0 {
		writeErr(w, 400, "companies 不能为空")
		return
	}
	conc := req.Concurrency
	if conc <= 0 {
		conc = 3
	}
	if conc > 4 {
		conc = 4
	}
	ctx, cancel := context.WithTimeout(r.Context(),
		time.Duration(len(comps))*150*time.Second+120*time.Second)
	defer cancel()

	type batchItem struct {
		Company    string   `json:"company"`
		Total      int      `json:"total"`
		NoRecord   bool     `json:"no_record"`
		Domains    []string `json:"domains"`
		Registered int      `json:"registered"`
		Error      string   `json:"error,omitempty"`
	}
	items := make([]batchItem, 0, len(comps))

	if !icpquery.BrowserBeianAvailable() {
		// 浏览器栈缺失：退化成逐个 HTTP 降级查询（走缓存与既有落库路径）。
		log.Printf("[icp-batch] 浏览器栈不可用，降级逐家查询（%d 家）", len(comps))
		for _, c := range comps {
			res, err := s.icpQuery(ctx, c)
			if err != nil {
				s.icpRecord(c, nil, nil, 0, "batch", 0, err)
				items = append(items, batchItem{Company: c, Error: err.Error()})
				continue
			}
			domains, registered := s.icpPersistAssets(res, 0)
			s.icpRecord(c, res, domains, registered, "batch", 0, nil)
			items = append(items, batchItem{Company: c, Total: res.Total,
				NoRecord: res.Total == 0, Domains: domains, Registered: registered})
		}
		writeJSON(w, 200, map[string]any{"items": items, "concurrency": 1, "fallback": true})
		return
	}

	batch := icpquery.QueryBatchBrowserParallel(ctx, comps, conc)
	for _, c := range comps {
		run := batch.Runs[c]
		if run.Err != "" {
			s.icpRecord(c, nil, nil, 0, "batch", 0, fmt.Errorf("%s", run.Err))
			items = append(items, batchItem{Company: c, Error: "ICP 备案查询失败: " + run.Err})
			continue
		}
		res := &icpquery.QueryResult{Company: c}
		if len(run.Records) == 0 {
			res.Note = "该单位未查询到 ICP 备案（工信部公共查询返回空列表，属正常结果）"
		} else {
			res.Total = len(run.Records)
			res.Records = run.Records
			res.Domains = extractRunDomains(run)
			res.Note = fmt.Sprintf("真实浏览器查询（%d 并发，独立会话）", conc)
			if n := strings.TrimSpace(run.Records[0].UnitName); n != "" {
				res.Company = n
			}
		}
		domains, registered := s.icpPersistAssets(res, 0)
		s.icpRecord(c, res, domains, registered, "batch", 0, nil)
		items = append(items, batchItem{Company: c, Total: res.Total,
			NoRecord: res.Total == 0, Domains: domains, Registered: registered})
	}
	writeJSON(w, 200, map[string]any{"items": items, "concurrency": conc})
}

// ── 预扫回退：企业名 → ICP 域名 → 种子目标 ─────────────────────────────

// icpSeedTargets 在目标文本解析不出 host/IP 时，按企业名称做 ICP 备案查询，
// 把备案域名构造成种子目标（预扫完整链路的入口）。同时登记根域资产与
// ip_port 授权对。查询失败返回空并留日志——任务不因此失败。
func (s *Server) icpSeedTargets(ctx context.Context, t *Task, text string) []seedTarget {
	names := extractCompanyNames(text)
	if len(names) == 0 {
		return nil
	}
	var out []seedTarget
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	for _, name := range names {
		res, err := s.icpQuery(ctx, name)
		if err != nil {
			log.Printf("[icp] task %s: 企业 %q 备案查询失败: %v", t.ID, name, err)
			s.prescanLog(t, "prescan", fmt.Sprintf("ICP 备案查询（%s）失败: %v", name, err))
			s.icpRecord(name, nil, nil, 0, "prescan", taskID, err)
			continue
		}
		if res.Total == 0 {
			s.prescanLog(t, "prescan", fmt.Sprintf("ICP 备案查询（%s）：未查询到备案（确认无备案，非查询失败）", name))
			s.icpRecord(name, res, nil, 0, "prescan", taskID, nil)
			continue
		}
		domains, registered := s.icpPersistAssets(res, taskID)
		s.icpRecord(name, res, domains, registered, "prescan", taskID, nil)
		for _, d := range domains {
			if net.ParseIP(d) != nil {
				continue // IP 形态（备案里偶见）走目标解析即可
			}
			out = append(out, seedTarget{
				scheme: "http", host: d, port: 80,
				rawURL: "http://" + d,
			})
			if t.ScopeGranularity == db.ScopeGranularityIPPort && taskID > 0 {
				if as := s.m.Assets(); as != nil {
					_ = as.AddTaskTargetScope(taskID, d, 80)
					_ = as.AddTaskTargetScope(taskID, d, 443)
				}
			}
		}
		s.prescanLog(t, "prescan", fmt.Sprintf("ICP 资产测绘（%s）：备案记录 %d 条、域名 %d 个，已登记为任务目标",
			name, res.Total, len(domains)))
	}
	return out
}
