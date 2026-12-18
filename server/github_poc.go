package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// GitHub PoC 检索：按需查公开仓库，不做定时拉取、不入库、不自动验证。
var reGitHubCVE = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
var reGitHubPoCQuery = regexp.MustCompile(`^[A-Za-z0-9 ._:/()-]{1,120}$`)

type githubPoCRepo struct {
	FullName    string   `json:"full_name"`
	HTMLURL     string   `json:"html_url"`
	Description string   `json:"description"`
	Stars       int      `json:"stargazers_count"`
	Language    string   `json:"language"`
	UpdatedAt   string   `json:"updated_at"`
	CVEs        []string `json:"cves"`
}

type githubPoCResult struct {
	Query   string          `json:"query"`
	Total   int             `json:"total_count"`
	Items   []githubPoCRepo `json:"items"`
	Warning string          `json:"warning,omitempty"`
}

// searchGitHubPoC 调 GitHub 仓库搜索 API 找公开 PoC/EXP 仓库。
// 支持可选 GITHUB_TOKEN / GH_TOKEN 提高限额；未认证时限 10 次/分钟。
func searchGitHubPoC(ctx context.Context, query string, limit int) (githubPoCResult, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return githubPoCResult{}, fmt.Errorf("查询词不能为空")
	}
	if limit <= 0 || limit > 30 {
		limit = 10
	}
	// 输入校验：只允许 CVE/产品关键词字符，长度受限，避免把任意内容拼进请求。
	if len(query) > 120 || !reGitHubPoCQuery.MatchString(query) {
		return githubPoCResult{}, fmt.Errorf("查询词只能包含字母、数字、空格与 - _ . : / （最长 120 字符）")
	}
	q := query
	if !strings.Contains(strings.ToLower(q), "poc") && !strings.Contains(strings.ToLower(q), "exploit") {
		q = q + " (poc OR exploit OR cve)"
	}
	params := url.Values{}
	params.Set("q", q)
	params.Set("sort", "stars")
	params.Set("order", "desc")
	params.Set("per_page", strconv.Itoa(limit))
	endpoint := "https://api.github.com/search/repositories?" + params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return githubPoCResult{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Jingwei-GitHubPoCSearch")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	} else if tok := strings.TrimSpace(os.Getenv("GH_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}, Timeout: 25 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return githubPoCResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return githubPoCResult{}, fmt.Errorf("GitHub 搜索 API 限流（HTTP %d），稍后再试或设置 GITHUB_TOKEN", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return githubPoCResult{}, fmt.Errorf("GitHub 搜索 API 返回 HTTP %d", resp.StatusCode)
	}
	var raw struct {
		TotalCount int `json:"total_count"`
		Items      []struct {
			FullName        string `json:"full_name"`
			HTMLURL         string `json:"html_url"`
			Description     string `json:"description"`
			StargazersCount int    `json:"stargazers_count"`
			Language        string `json:"language"`
			UpdatedAt       string `json:"updated_at"`
		} `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return githubPoCResult{}, fmt.Errorf("解析 GitHub 响应失败：%w", err)
	}
	out := githubPoCResult{Query: query, Total: raw.TotalCount, Items: make([]githubPoCRepo, 0, len(raw.Items))}
	for _, it := range raw.Items {
		cves := map[string]bool{}
		for _, m := range reGitHubCVE.FindAllString(it.FullName+" "+it.Description, -1) {
			cves[strings.ToUpper(m)] = true
		}
		var cveList []string
		for c := range cves {
			cveList = append(cveList, c)
		}
		out.Items = append(out.Items, githubPoCRepo{
			FullName:    it.FullName,
			HTMLURL:     it.HTMLURL,
			Description: it.Description,
			Stars:       it.StargazersCount,
			Language:    it.Language,
			UpdatedAt:   it.UpdatedAt,
			CVEs:        cveList,
		})
	}
	return out, nil
}

// toolSearchGitHubPoC 暴露给 LLM：发现组件/CVE 漏洞时按需检索公开 PoC 参考。
func (s *Server) toolSearchGitHubPoC() actool.CoreTool {
	return roTool("search_github_poc",
		"按需在 GitHub 检索公开漏洞 PoC/EXP 仓库（不自动拉取情报、不入库）。当发现软件组件漏洞、已知 CVE 或指纹命中特定产品版本、而现有 POC 模板库没有对应模板时调用本工具，返回按 star 排序的仓库名、链接、描述、star 数与提取出的 CVE 编号，供进一步验证或参考。",
		objSchema(map[string]any{
			"query": strParam("检索词：CVE 编号（如 CVE-2026-127507）或产品+版本+关键词（如 Oracle XDB RCE）"),
			"limit": map[string]any{"type": "integer", "description": "返回条数，默认 10，最大 30"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数格式错误：" + err.Error()), nil
			}
			res, err := searchGitHubPoC(ctx, a.Query, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

// githubPoCHandler GET /api/github-poc?q=...&limit=...
func (s *Server) githubPoCHandler(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeErr(w, 400, "q 不能为空")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	res, err := searchGitHubPoC(r.Context(), q, limit)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, res)
}
