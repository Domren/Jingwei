package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/pocparse"
)

// CVE 情报 + PoC 采集：
//   - NVD 年度 feed / 增量 API 导入 CVE 元数据
//   - 目标口径：CVSS ≥ 阈值 且 AC:L（低利用难度）且 PR:N（免认证）且 AV:N（网络可达）
//   - 按优先级对缺 PoC 的目标 CVE 去 GitHub 找公开 PoC，转换成 nuclei 模板入库
// 采集到的模板 source='cve_poc'，与官方 nuclei 同步（source='nuclei'）互不覆盖。

const (
	settingCVEPoCEnabled   = "cve_poc_daily_enabled"
	settingCVEPoCHour      = "cve_poc_daily_hour"
	settingCVEPoCMinCVSS   = "cve_poc_min_cvss"
	settingCVEPoCNoAuth    = "cve_poc_require_no_auth"
	settingCVEPoCNetwork   = "cve_poc_require_network"
	settingCVEPoCPerRun    = "cve_poc_harvest_per_run"
	settingCVEPoCYears     = "cve_poc_nvd_years"
	settingCVEPoCLastDay   = "cve_poc_last_run_day"
	cvePocTemplateSource   = "cve_poc"
	cvePocMaxFeedBytes     = 400 << 20 // 单个年度 feed 上限
	cvePocMaxRepoBytes     = 40 << 20  // 单个 PoC 仓库压缩包上限
	cvePocMaxRepoEntries   = 8000
	cvePocMaxFileBytes     = 256 << 10
	cvePocMaxTemplatesCVE  = 6
	cvePocNVDBase          = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%d.json.gz"
	cvePocNVDIncremental   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	cvePocGitHubSearch     = "https://api.github.com/search/repositories"
	cvePocCodeload         = "https://codeload.github.com/"
	cvePocDefaultMinCVSS   = 7.0
	cvePocDefaultPerRun    = 50
	cvePocDefaultNVDYears  = 20
	cvePocSearchGapNoToken = 6 * time.Second
	cvePocSearchGapToken   = 2 * time.Second
)

type cvePocSettings struct {
	Enabled        bool    `json:"enabled"`
	Hour           int     `json:"hour"`
	MinCVSS        float64 `json:"min_cvss"`
	RequireNoAuth  bool    `json:"require_no_auth"`
	RequireNetwork bool    `json:"require_network"`
	PerRun         int     `json:"harvest_per_run"`
	Years          int     `json:"nvd_years"`
}

type cvePocState struct {
	mu       sync.Mutex
	running  bool
	kind     string
	stage    string
	started  time.Time
	finished time.Time
	fetched  int
	created  int
	updated  int
	skipped  int
	errMsg   string
}

func (st *cvePocState) snapshot() map[string]any {
	st.mu.Lock()
	defer st.mu.Unlock()
	return map[string]any{
		"running": st.running, "kind": st.kind, "stage": st.stage,
		"started_at": st.started, "finished_at": st.finished,
		"fetched": st.fetched, "created": st.created, "updated": st.updated,
		"skipped": st.skipped, "error": st.errMsg,
	}
}

func (s *Server) cvePocSettings() cvePocSettings {
	out := cvePocSettings{Hour: 3, MinCVSS: cvePocDefaultMinCVSS, RequireNoAuth: true,
		RequireNetwork: true, PerRun: cvePocDefaultPerRun, Years: cvePocDefaultNVDYears}
	pg := s.m.pg
	if pg == nil {
		return out
	}
	if v, ok, _ := pg.GetSetting(settingCVEPoCEnabled); ok {
		out.Enabled = v == "true"
	}
	if v, ok, _ := pg.GetSetting(settingCVEPoCHour); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 && n <= 23 {
			out.Hour = n
		}
	}
	if v, ok, _ := pg.GetSetting(settingCVEPoCMinCVSS); ok {
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && f >= 0 && f <= 10 {
			out.MinCVSS = f
		}
	}
	if v, ok, _ := pg.GetSetting(settingCVEPoCNoAuth); ok {
		out.RequireNoAuth = v == "true"
	}
	if v, ok, _ := pg.GetSetting(settingCVEPoCNetwork); ok {
		out.RequireNetwork = v == "true"
	}
	if v, ok, _ := pg.GetSetting(settingCVEPoCPerRun); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 && n <= 2000 {
			out.PerRun = n
		}
	}
	if v, ok, _ := pg.GetSetting(settingCVEPoCYears); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 && n <= 30 {
			out.Years = n
		}
	}
	return out
}

func (s *Server) cvePocSaveSettings(in cvePocSettings) error {
	pg := s.m.pg
	if pg == nil {
		return fmt.Errorf("数据库不可用")
	}
	if in.Hour < 0 || in.Hour > 23 {
		return fmt.Errorf("hour 必须在 0-23 之间")
	}
	if in.MinCVSS < 0 || in.MinCVSS > 10 {
		return fmt.Errorf("min_cvss 必须在 0-10 之间")
	}
	if in.PerRun < 1 || in.PerRun > 2000 {
		return fmt.Errorf("harvest_per_run 必须在 1-2000 之间")
	}
	if in.Years < 1 || in.Years > 30 {
		return fmt.Errorf("nvd_years 必须在 1-30 之间")
	}
	pairs := map[string]string{
		settingCVEPoCEnabled: strconv.FormatBool(in.Enabled),
		settingCVEPoCHour:    strconv.Itoa(in.Hour),
		settingCVEPoCMinCVSS: strconv.FormatFloat(in.MinCVSS, 'f', 1, 64),
		settingCVEPoCNoAuth:  strconv.FormatBool(in.RequireNoAuth),
		settingCVEPoCNetwork: strconv.FormatBool(in.RequireNetwork),
		settingCVEPoCPerRun:  strconv.Itoa(in.PerRun),
		settingCVEPoCYears:   strconv.Itoa(in.Years),
	}
	for k, v := range pairs {
		if err := pg.SetSetting(k, v); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) cvePocClient(timeout time.Duration) *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}, Timeout: timeout}
}

func (s *Server) cvePocGitHubToken() string {
	if v := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("GH_TOKEN"))
}

// ── NVD 导入 ───────────────────────────────────────────────────────────────

type nvdMetric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

type nvdItem struct {
	CVE struct {
		ID           string `json:"id"`
		Published    string `json:"published"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics    map[string][]nvdMetric `json:"metrics"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	} `json:"cve"`
}

var (
	reCvePocVectorAC = regexp.MustCompile(`AC:([LMH])`)
	reCvePocVectorPR = regexp.MustCompile(`PR:([NLH])`)
	reCvePocVectorAV = regexp.MustCompile(`AV:([NALP])`)
	reCvePocVectorAu = regexp.MustCompile(`Au:([NSM])`)
)

// parseNVDTime 兼容 NVD 的两种时间写法：带时区偏移（增量 API 的部分版本）
// 与不带时区的本地时间（年度 feed / 增量 API 常见，如 2026-12-01T10:15:00.000）。
// 之前只按 RFC3339 解析，导致 published_at 全量为空、年度分布与优先级加权失效。
func parseNVDTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339,
		"2006-01-02T15:04:05.000Z07:00",
		"2006-01-02T15:04:05.000",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func (s *Server) cvePocItemToIntel(it nvdItem, cfg cvePocSettings) *db.CVEIntel {
	c := it.CVE
	if c.ID == "" {
		return nil
	}
	out := &db.CVEIntel{CVEID: c.ID, PoCStatus: "none"}
	var score float64
	var sev, vec string
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30"} {
		if ms, ok := c.Metrics[key]; ok && len(ms) > 0 {
			score, sev, vec = ms[0].CVSSData.BaseScore, ms[0].CVSSData.BaseSeverity, ms[0].CVSSData.VectorString
			break
		}
	}
	if vec == "" {
		if ms, ok := c.Metrics["cvssMetricV2"]; ok && len(ms) > 0 {
			score, vec = ms[0].CVSSData.BaseScore, ms[0].CVSSData.VectorString
			sev = ms[0].BaseSeverity
		}
	}
	if vec == "" {
		return nil // 没有评分的不入库
	}
	out.CVSSScore = &score
	out.Severity = strings.ToLower(sev)
	out.Vector = vec
	if m := reCvePocVectorAV.FindStringSubmatch(vec); len(m) == 2 {
		out.AttackVector = m[1]
	}
	if m := reCvePocVectorAC.FindStringSubmatch(vec); len(m) == 2 {
		out.AttackComplexity = m[1]
	}
	if m := reCvePocVectorPR.FindStringSubmatch(vec); len(m) == 2 {
		out.AuthRequired = m[1]
	} else if m := reCvePocVectorAu.FindStringSubmatch(vec); len(m) == 2 {
		switch m[1] {
		case "N":
			out.AuthRequired = "N"
		default:
			out.AuthRequired = "L"
		}
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" || out.Description == "" {
			out.Description = d.Value
		}
	}
	for _, r := range c.References {
		if len(out.Refs) < 8 {
			out.Refs = append(out.Refs, r.URL)
		}
	}
	if t, ok := parseNVDTime(c.Published); ok {
		out.PublishedAt = &t
	}
	lowAC := out.AttackComplexity == "L"
	noAuth := out.AuthRequired == "N"
	network := out.AttackVector == "N"
	out.IsTarget = score >= cfg.MinCVSS && lowAC &&
		(!cfg.RequireNoAuth || noAuth) && (!cfg.RequireNetwork || network)
	out.Priority = int(score * 10)
	if out.PublishedAt != nil && out.PublishedAt.Year() >= 2015 {
		out.Priority += 20
	}
	return out
}

// cvePocImportFeed 流式解析一个年度 feed（gzip JSON），避免整年数据进内存。
func (s *Server) cvePocImportFeed(ctx context.Context, year int, cfg cvePocSettings) (fetched, created, updated, skipped int, err error) {
	url := fmt.Sprintf(cvePocNVDBase, year)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	resp, err := s.cvePocClient(15 * time.Minute).Do(req)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, 0, 0, fmt.Errorf("NVD feed %d 返回 HTTP %d", year, resp.StatusCode)
	}
	gz, err := gzip.NewReader(io.LimitReader(resp.Body, cvePocMaxFeedBytes))
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer gz.Close()
	dec := json.NewDecoder(gz)
	if _, err := dec.Token(); err != nil { // {
		return 0, 0, 0, 0, err
	}
	pg := s.m.pg
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fetched, created, updated, skipped, err
		}
		key, _ := keyTok.(string)
		if key != "vulnerabilities" {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return fetched, created, updated, skipped, err
			}
			continue
		}
		if _, err := dec.Token(); err != nil { // [
			return fetched, created, updated, skipped, err
		}
		for dec.More() {
			var item nvdItem
			if err := dec.Decode(&item); err != nil {
				return fetched, created, updated, skipped, err
			}
			fetched++
			intel := s.cvePocItemToIntel(item, cfg)
			if intel == nil {
				skipped++
				continue
			}
			wasCreated, err := pg.UpsertCVEIntel(intel)
			if err != nil {
				skipped++
				continue
			}
			if wasCreated {
				created++
			} else {
				updated++
			}
		}
		if _, err := dec.Token(); err != nil { // ]
			return fetched, created, updated, skipped, err
		}
	}
	return fetched, created, updated, skipped, nil
}

// cvePocImportIncremental 用 NVD REST API 拉最近 days 天新增/变更的 CVE。
func (s *Server) cvePocImportIncremental(ctx context.Context, days int, cfg cvePocSettings) (fetched, created, updated, skipped int, err error) {
	if days <= 0 {
		days = 1
	}
	end := time.Now().UTC()
	start := end.AddDate(0, 0, -days)
	pg := s.m.pg
	for index := 0; ; index += 2000 {
		q := fmt.Sprintf("%s?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=2000&startIndex=%d",
			cvePocNVDIncremental, start.Format("2006-01-02T15:04:05.000"), end.Format("2006-01-02T15:04:05.000"), index)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, q, nil)
		if err != nil {
			return fetched, created, updated, skipped, err
		}
		resp, err := s.cvePocClient(2 * time.Minute).Do(req)
		if err != nil {
			return fetched, created, updated, skipped, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return fetched, created, updated, skipped, fmt.Errorf("NVD API 返回 HTTP %d", resp.StatusCode)
		}
		var page struct {
			TotalResults int       `json:"totalResults"`
			Vulns        []nvdItem `json:"vulnerabilities"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&page)
		_ = resp.Body.Close()
		if err != nil {
			return fetched, created, updated, skipped, err
		}
		for _, item := range page.Vulns {
			fetched++
			intel := s.cvePocItemToIntel(item, cfg)
			if intel == nil {
				skipped++
				continue
			}
			wasCreated, err := pg.UpsertCVEIntel(intel)
			if err != nil {
				skipped++
				continue
			}
			if wasCreated {
				created++
			} else {
				updated++
			}
		}
		if index+2000 >= page.TotalResults || len(page.Vulns) == 0 {
			break
		}
		time.Sleep(6 * time.Second) // NVD 未认证限速
	}
	return fetched, created, updated, skipped, nil
}

// ── GitHub PoC 采集 ───────────────────────────────────────────────────────

type ghRepo struct {
	FullName string `json:"full_name"`
	Stars    int    `json:"stargazers_count"`
	Archived bool   `json:"archived"`
}

// reGhRepoName 只接受 owner/repo 形态，杜绝把搜索结果拼进 URL 造成 SSRF/路径穿越。
var reGhRepoName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)

// cvePocSearchRepos 用多个关键词搜候选仓库（按 star 降序、去重），最多返回 max 个。
//
// 未带 token 时搜索 API 只有 10 次/分钟：三个关键词连发必然撞限流，
// 所以无 token 只用「 poc」一个关键词并拉长间隔；有 token 才三词全用。
func (s *Server) cvePocSearchRepos(ctx context.Context, cveID string, max int) ([]string, error) {
	if max <= 0 {
		max = 3
	}
	keywords := []string{" nuclei", " poc", " exploit"}
	gap := 2 * time.Second
	if s.cvePocGitHubToken() == "" {
		keywords = []string{" poc"}
		gap = 7 * time.Second // 10 次/分钟，留出余量
	}
	seen := map[string]bool{}
	var repos []string
	for _, kw := range keywords {
		q := cveID + kw
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			cvePocGitHubSearch+"?q="+urlQueryEscape(q)+"&sort=stars&order=desc&per_page=5", nil)
		if err != nil {
			return repos, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "Jingwei-CVEPoC")
		if tok := s.cvePocGitHubToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := s.cvePocClient(30 * time.Second).Do(req)
		if err != nil {
			return repos, err
		}
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
			_ = resp.Body.Close()
			return repos, fmt.Errorf("GitHub 限流（HTTP %d）", resp.StatusCode)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return repos, fmt.Errorf("GitHub 搜索 HTTP %d", resp.StatusCode)
		}
		var out struct {
			Items []ghRepo `json:"items"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out)
		_ = resp.Body.Close()
		if err != nil {
			return repos, err
		}
		for _, r := range out.Items {
			if r.Archived || !reGhRepoName.MatchString(r.FullName) || seen[r.FullName] {
				continue
			}
			seen[r.FullName] = true
			repos = append(repos, r.FullName)
			if len(repos) >= max {
				return repos, nil
			}
		}
		time.Sleep(gap) // 搜索 API 限速
	}
	return repos, nil
}

func urlQueryEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == '~':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('+')
		default:
			for _, by := range []byte(string(r)) {
				b.WriteString(fmt.Sprintf("%%%02X", by))
			}
		}
	}
	return b.String()
}

// cvePocHarvestRepo 下载仓库压缩包并把里面的 POC 转成 nuclei 模板。
func (s *Server) cvePocHarvestRepo(ctx context.Context, repo string, meta cvePocMeta) (int, error) {
	var lastErr error
	for _, branch := range []string{"main", "master"} {
		url := cvePocCodeload + repo + "/tar.gz/refs/heads/" + branch
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return 0, err
		}
		resp, err := s.cvePocClient(5 * time.Minute).Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("下载仓库 HTTP %d", resp.StatusCode)
			continue
		}
		n, err := s.cvePocExtractTemplates(ctx, resp.Body, repo, meta)
		_ = resp.Body.Close()
		return n, err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("仓库不可用")
	}
	return 0, lastErr
}

// cvePocCounters 是一次仓库采集的计数，用来把「为什么没导入」讲清楚。
type cvePocCounters struct {
	entries, considered, candidates, parseFail, imported, disabled int
	skippedNoise, skippedIrrelevant, skippedNotNuclei              int
}

// cvePocCandidatesFor 按文件类型挑转换器。第二个返回值表示「是 YAML 但既不是 nuclei
// 也不是 xray/afrog」——原来这种文件会被当模板丢给解析器，实测 120 个候选 100% 解析失败。
func cvePocCandidatesFor(name string, content []byte, cveID string) ([]cvePocCandidate, bool) {
	switch {
	case strings.HasSuffix(name, ".md"):
		return cvePocFromMarkdown(content, cveID), false
	case strings.HasSuffix(name, ".yaml"), strings.HasSuffix(name, ".yml"):
		if cvePocLooksLikeNuclei(content) {
			return []cvePocCandidate{{Content: content, Format: "nuclei"}}, false
		}
		var cands []cvePocCandidate
		if b, ok := cvePocFromXray(content, cveID); ok {
			cands = append(cands, cvePocCandidate{Content: b, Format: "xray"})
		}
		if b, ok := cvePocFromAfrog(content, cveID); ok {
			cands = append(cands, cvePocCandidate{Content: b, Format: "afrog"})
		}
		return cands, len(cands) == 0
	default:
		return cvePocFromScript(content, cveID, cvePocTitleFromName(name, cveID)), false
	}
}

// cvePocImportCandidate 解析并入库一个候选模板；返回 true 表示已达单 CVE 模板上限。
func (s *Server) cvePocImportCandidate(cts *cvePocCounters, cand cvePocCandidate, repo, name, sourceURL string, meta cvePocMeta) bool {
	if cts.imported >= cvePocMaxTemplatesCVE {
		log.Printf("[cve-poc] %s 仓库 %s 已达单 CVE 模板上限 %d", meta.CVEID, repo, cvePocMaxTemplatesCVE)
		return true
	}
	cts.candidates++
	tpl, err := pocparse.Parse(cand.Content, cvePocID(meta.CVEID, repo+name))
	if err != nil || tpl.Protocol == "" {
		cts.parseFail++
		return false
	}
	// 模板本身带 CVE 编号（nuclei classification / xray / afrog / 脚本转换都会写），
	// 解析缺失时用采集任务已知的编号兜底，保证 POC 库的 cve_id 列完整。
	if strings.TrimSpace(tpl.CVEID) == "" {
		tpl.CVEID = strings.ToUpper(strings.TrimSpace(meta.CVEID))
	}
	tpl.Name = cvePocName(tpl.Name, meta.CVEID)
	tpl.Tags = cvePocCleanTags(tpl.Tags, meta.CVEID)
	row, err := s.m.pg.CreatePOCTemplate(tpl, cvePocTemplateSource, sourceURL)
	if err != nil {
		return false // 重复模板
	}
	enabled := true
	note := "CVE PoC 自动采集"
	if cand.Weak {
		// 只有状态码判据：入库但默认停用，避免误报；人工复核后可启用。
		enabled = false
		note = "仅状态码判据，默认停用，需人工复核后启用"
		if row != nil {
			off := false
			if _, err := s.m.pg.UpdatePOCTemplate(row.ID, nil, nil, nil, &off); err != nil {
				log.Printf("[cve-poc] %s 停用弱模板失败：%v", meta.CVEID, err)
			}
		}
		cts.disabled++
	}
	// 归类 + 指纹：模板进了库还不够，厂商/产品/漏洞类型/指纹词要一起落，
	// 否则指纹匹配选模板时这批 PoC 永远选不上。
	vendor, product, category, fingerprint, confidence := cvePocClassify(meta, tpl)
	if err := s.m.pg.UpsertPOCCatalog(db.POCCatalogEntry{
		TemplateID:     tpl.TemplateID,
		Name:           tpl.Name,
		Vendor:         vendor,
		Product:        product,
		Category:       category,
		Fingerprint:    fingerprint,
		Tags:           tpl.Tags,
		CVEID:          strings.ToUpper(strings.TrimSpace(meta.CVEID)),
		Severity:       tpl.Severity,
		SourceRepo:     repo,
		SourceURL:      sourceURL,
		OriginalFormat: cand.Format,
		Confidence:     confidence,
		Enabled:        enabled,
		Note:           note,
	}); err != nil {
		log.Printf("[cve-poc] %s 目录元数据写入失败（模板已入库）：%v", meta.CVEID, err)
	}
	cts.imported++
	return false
}

func (s *Server) cvePocExtractTemplates(ctx context.Context, body io.Reader, repo string, meta cvePocMeta) (int, error) {
	gz, err := gzip.NewReader(io.LimitReader(body, cvePocMaxRepoBytes))
	if err != nil {
		return 0, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var cts cvePocCounters
	// 仓库名里带 CVE 编号 = 专库，整仓收；否则只收路径或内容里提到该 CVE 的文件，
	// 免得大杂烩仓库里几百个无关模板被挂到当前 CVE 名下。
	strict := !cvePocRelevantPath(repo, meta.CVEID)
	for {
		if err := ctx.Err(); err != nil {
			return cts.imported, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return cts.imported, err
		}
		cts.entries++
		if cts.entries > cvePocMaxRepoEntries {
			break
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size <= 0 || hdr.Size > cvePocMaxFileBytes {
			continue
		}
		name := strings.ToLower(path.Base(hdr.Name)) // 只用文件名，杜绝路径穿越
		if cvePocSkipEntry(hdr.Name, name) {
			cts.skippedNoise++
			continue
		}
		if !cvePocExtOK(name) {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(tr, cvePocMaxFileBytes))
		if err != nil || len(content) == 0 {
			continue
		}
		if strict && !cvePocRelevantPath(hdr.Name, meta.CVEID) && !cvePocContentMentions(content, meta.CVEID) {
			cts.skippedIrrelevant++
			continue
		}
		cts.considered++
		sourceURL := "https://github.com/" + repo + "/blob/HEAD/" + path.Base(hdr.Name)
		cands, notNuclei := cvePocCandidatesFor(name, content, meta.CVEID)
		if notNuclei {
			cts.skippedNotNuclei++
		}
		for _, cand := range cands {
			if s.cvePocImportCandidate(&cts, cand, repo, name, sourceURL, meta) {
				return cts.imported, nil
			}
		}
	}
	log.Printf("[cve-poc] %s 仓库 %s：条目 %d，候选文件 %d，候选模板 %d，解析失败 %d，导入 %d（其中默认停用 %d）｜跳过：噪声 %d、无关 %d、非 nuclei %d",
		meta.CVEID, repo, cts.entries, cts.considered, cts.candidates, cts.parseFail, cts.imported, cts.disabled,
		cts.skippedNoise, cts.skippedIrrelevant, cts.skippedNotNuclei)
	return cts.imported, nil
}

// cvePocHarvestOne 针对单个 CVE 采集（手动触发/链路验证用）。
func (s *Server) cvePocHarvestOne(ctx context.Context, cveID string) (int, error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if !reCvePocIDShape.MatchString(cveID) {
		return 0, fmt.Errorf("CVE 编号格式不对")
	}
	meta := s.cvePocMetaOf(cveID)
	repos, err := s.cvePocSearchRepos(ctx, cveID, 3)
	if err != nil && len(repos) == 0 {
		return 0, err
	}
	if len(repos) == 0 {
		log.Printf("[cve-poc] %s 未搜到公开 PoC 仓库", cveID)
		_ = s.m.pg.MarkCVEPoC(cveID, "none", 0)
		return 0, nil
	}
	total := 0
	for _, repo := range repos {
		log.Printf("[cve-poc] %s 尝试仓库 %s", cveID, repo)
		n, err := s.cvePocHarvestRepo(ctx, repo, meta)
		if err != nil {
			log.Printf("[cve-poc] %s 仓库 %s 处理失败：%v", cveID, repo, err)
		}
		total += n
		if total > 0 {
			break
		}
	}
	if total > 0 {
		_ = s.m.pg.MarkCVEPoC(cveID, "imported", total)
	} else {
		_ = s.m.pg.MarkCVEPoC(cveID, "none", 0)
	}
	return total, nil
}

// cvePocMetaOf 取该 CVE 的描述/等级，供归类与指纹推导使用（查不到就留空）。
func (s *Server) cvePocMetaOf(cveID string) cvePocMeta {
	meta := cvePocMeta{CVEID: cveID}
	items, _, err := s.m.pg.ListCVEIntel(db.CVEIntelFilter{Query: cveID, Page: 0, Size: 5})
	if err != nil {
		return meta
	}
	for _, it := range items {
		if strings.EqualFold(it.CVEID, cveID) {
			meta.Description = it.Description
			meta.Severity = it.Severity
			break
		}
	}
	return meta
}

var reCvePocIDShape = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// cvePocShouldMarkNone 决定是否把 CVE 标成「确认没有 PoC」。
// 只有「搜索成功且确实没找到仓库」才算确认；任何失败（限流/DNS/超时）都不能标，
// 否则还没真正查过的 CVE 会被永久跳过，采集器会在固定排序下空转。
func cvePocShouldMarkNone(repos []string, err error) bool {
	return err == nil && len(repos) == 0
}

// cvePocHarvest 按优先级给缺 PoC 的目标 CVE 找公开 PoC 并入库。
//
// 队列推进：用 OnlyStale（30 天冷却 + 最久未检查优先）取任务，处理完的会带上
// last_checked_at，下一轮不再入选，否则固定排序下永远只跑最前面那几个。
// 限流处理：GitHub 搜索 API 未带 token 只有 10 次/分钟，撞限流不再整轮中止，
// 而是原地等待后重试同一个 CVE——否则一千多个目标永远只能跑前几个。
// 网络/DNS 失败同样重试，且一律不标成 none（那是「确认没有 PoC」的语义）。
func (s *Server) cvePocHarvest(ctx context.Context, limit int) (fetched, created, skipped int, err error) {
	cfg := s.cvePocSettings()
	if limit <= 0 {
		limit = cfg.PerRun
	}
	items, _, err := s.m.pg.ListCVEIntel(db.CVEIntelFilter{OnlyTarget: true, OnlyStale: true, Page: 0, Size: limit})
	if err != nil {
		return 0, 0, 0, err
	}
	gap := cvePocSearchGapNoToken
	if s.cvePocGitHubToken() != "" {
		gap = cvePocSearchGapToken
	}
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return fetched, created, skipped, err
		}
		fetched++
		meta := cvePocMeta{CVEID: it.CVEID, Description: it.Description, Severity: it.Severity}
		var repos []string
		for attempt := 0; attempt < 3; attempt++ {
			repos, err = s.cvePocSearchRepos(ctx, it.CVEID, 3)
			if err == nil {
				break
			}
			log.Printf("[cve-poc] %s 搜索失败（第 %d 次）：%v", it.CVEID, attempt+1, err)
			rateLimited := strings.Contains(err.Error(), "限流")
			if attempt < 2 {
				wait := 2 * time.Second // DNS/网络抖动，短退避即可
				if rateLimited {
					wait = 70 * time.Second // 等限流窗口过去再试
				}
				select {
				case <-ctx.Done():
					return fetched, created, skipped, ctx.Err()
				case <-time.After(wait):
				}
			}
		}
		if cvePocShouldMarkNone(repos, err) {
			_ = s.m.pg.MarkCVEPoC(it.CVEID, "none", 0)
			skipped++
			time.Sleep(gap)
			continue
		}
		if len(repos) == 0 {
			// 搜索失败（限流、DNS、网络超时）不能标成「没有 PoC」（none 表示确认查过且没有）。
			// 但必须记录检查时间：否则 last_checked_at 一直是 NULL，在 NULLS FIRST 排序下
			// 每轮都排最前，队列反而彻底卡死。只 touch 不改状态，30 天后自动重试。
			log.Printf("[cve-poc] %s 搜索未成功，仅记录检查时间：%v", it.CVEID, err)
			_ = s.m.pg.MarkCVEPoCChecked(it.CVEID)
			skipped++
			time.Sleep(gap)
			continue
		}
		n := 0
		harvestFailed := false
		for _, repo := range repos {
			got, err := s.cvePocHarvestRepo(ctx, repo, meta)
			if err != nil {
				log.Printf("[cve-poc] %s 仓库 %s 处理失败：%v", it.CVEID, repo, err)
				harvestFailed = true
				continue
			}
			n += got
			if n > 0 {
				break
			}
		}
		if n > 0 {
			created += n
			_ = s.m.pg.MarkCVEPoC(it.CVEID, "imported", n)
		} else if harvestFailed {
			// 搜到了仓库但下载/解压全失败（DNS/网络/限流）：同样只 touch，不误标 none。
			log.Printf("[cve-poc] %s 仓库处理均失败，仅记录检查时间", it.CVEID)
			_ = s.m.pg.MarkCVEPoCChecked(it.CVEID)
			skipped++
		} else {
			_ = s.m.pg.MarkCVEPoC(it.CVEID, "none", 0)
			skipped++
		}
		time.Sleep(gap)
	}
	return fetched, created, skipped, nil
}

// ── 运行入口 ───────────────────────────────────────────────────────────────

func (s *Server) cvePocRun(ctx context.Context, kind string, years, limit int) {
	st := s.cvePoc
	st.mu.Lock()
	if st.running {
		st.mu.Unlock()
		return
	}
	st.running, st.kind, st.stage = true, kind, "准备"
	st.started, st.finished = time.Now(), time.Time{}
	st.fetched, st.created, st.updated, st.skipped, st.errMsg = 0, 0, 0, 0, ""
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		st.running = false
		st.finished = time.Now()
		st.mu.Unlock()
	}()

	cfg := s.cvePocSettings()
	runID, _ := s.m.pg.StartCVEPoCRun(kind)
	total := struct{ fetched, created, updated, skipped int }{}
	fail := ""

	switch kind {
	case "nvd":
		if years <= 0 {
			years = cfg.Years
		}
		nowYear := time.Now().Year()
		for y := nowYear; y > nowYear-years; y-- {
			st.mu.Lock()
			st.stage = fmt.Sprintf("导入 NVD %d", y)
			st.mu.Unlock()
			f, c, u, sk, err := s.cvePocImportFeed(ctx, y, cfg)
			total.fetched += f
			total.created += c
			total.updated += u
			total.skipped += sk
			if err != nil {
				log.Printf("[cve-poc] NVD %d 导入失败：%v", y, err)
				fail = err.Error()
			}
		}
	case "incremental":
		st.mu.Lock()
		st.stage = "NVD 增量导入"
		st.mu.Unlock()
		f, c, u, sk, err := s.cvePocImportIncremental(ctx, 2, cfg)
		total.fetched, total.created, total.updated, total.skipped = f, c, u, sk
		if err != nil {
			fail = err.Error()
		}
	case "harvest":
		st.mu.Lock()
		st.stage = "GitHub PoC 采集"
		st.mu.Unlock()
		f, c, sk, err := s.cvePocHarvest(ctx, limit)
		total.fetched, total.created, total.skipped = f, c, sk
		if err != nil {
			fail = err.Error()
		}
	default: // all：先增量再采集
		st.mu.Lock()
		st.stage = "NVD 增量导入"
		st.mu.Unlock()
		f, c, u, sk, err := s.cvePocImportIncremental(ctx, 2, cfg)
		total.fetched, total.created, total.updated, total.skipped = f, c, u, sk
		if err != nil {
			fail = err.Error()
		}
		st.mu.Lock()
		st.stage = "GitHub PoC 采集"
		st.mu.Unlock()
		f2, c2, sk2, err2 := s.cvePocHarvest(ctx, limit)
		total.fetched += f2
		total.created += c2
		total.skipped += sk2
		if err2 != nil && fail == "" {
			fail = err2.Error()
		}
	}

	st.mu.Lock()
	st.stage = "完成"
	st.fetched, st.created, st.updated, st.skipped, st.errMsg = total.fetched, total.created, total.updated, total.skipped, fail
	st.mu.Unlock()
	if runID > 0 {
		_ = s.m.pg.FinishCVEPoCRun(runID, total.fetched, total.created, total.updated, total.skipped, fail)
	}
}

// runCVEPoCDaily 每日定时：到点跑一次「NVD 增量 + PoC 采集」。
func (s *Server) runCVEPoCDaily(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := s.cvePocSettings()
			if !cfg.Enabled {
				continue
			}
			now := time.Now()
			if now.Hour() != cfg.Hour {
				continue
			}
			day := now.Format("2006-01-02")
			if v, ok, _ := s.m.pg.GetSetting(settingCVEPoCLastDay); ok && v == day {
				continue
			}
			_ = s.m.pg.SetSetting(settingCVEPoCLastDay, day)
			log.Printf("[cve-poc] 每日定时启动（%s）", day)
			s.cvePocRun(ctx, "all", 0, 0)
		}
	}
}

// ── HTTP 端点 ──────────────────────────────────────────────────────────────

func (s *Server) cvePocSettingsGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cvePocSettings())
}

func (s *Server) cvePocSettingsPut(w http.ResponseWriter, r *http.Request) {
	var in cvePocSettings
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if err := s.cvePocSaveSettings(in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, s.cvePocSettings())
}

func (s *Server) cvePocStatsHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.CVEIntelStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"stats": stats, "state": s.cvePoc.snapshot()})
}

func (s *Server) cvePocTargetsHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	f := db.CVEIntelFilter{
		Query:       strings.TrimSpace(q.Get("q")),
		OnlyTarget:  q.Get("target") != "0",
		OnlyMissing: q.Get("missing") == "1",
		Page:        atoiDefault(q.Get("page"), 0),
		Size:        atoiDefault(q.Get("size"), 50),
	}
	items, total, err := pg.ListCVEIntel(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Server) cvePocRunsHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListCVEPoCRuns(atoiDefault(r.URL.Query().Get("limit"), 20))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) cvePocRunHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Kind  string `json:"kind"`
		Years int    `json:"years"`
		Limit int    `json:"limit"`
		CVE   string `json:"cve"`
	}
	_ = decode(r, &req)
	switch req.Kind {
	case "nvd", "incremental", "harvest", "all":
	default:
		req.Kind = "all"
	}
	st := s.cvePoc
	st.mu.Lock()
	running := st.running
	st.mu.Unlock()
	if running {
		writeErr(w, 409, "已有采集任务在跑")
		return
	}
	if strings.TrimSpace(req.CVE) != "" {
		go func() {
			n, err := s.cvePocHarvestOne(s.ctx, req.CVE)
			if err != nil {
				log.Printf("[cve-poc] 单个采集 %s 失败：%v", req.CVE, err)
			} else {
				log.Printf("[cve-poc] 单个采集 %s 完成，导入 %d 条模板", req.CVE, n)
			}
		}()
		writeJSON(w, 200, map[string]any{"started": true, "cve": req.CVE})
		return
	}
	go s.cvePocRun(s.ctx, req.Kind, req.Years, req.Limit)
	writeJSON(w, 200, map[string]any{"started": true, "kind": req.Kind})
}
