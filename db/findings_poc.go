package db

import (
	"strings"
)

// FindingPOCMeta 是「这条发现命中的 nuclei 模板」的漏洞编号元数据。
//
// 报告的 CVE 编号有两个可能来源，优先级不同：
//   - 模板事实：finding 经 scan_task_results 关联到 poc_templates，
//     模板自带的 cve-id/cwe-id/cvss-score 是**扫描时就已确定的**，可追溯；
//   - 文本提及：agent 在 name/summary/evidence 里写到某个 CVE 编号，
//     可能只是顺带引用了组件指纹的版本号（jQuery 的 CVE 被挂到 nginx 的发现上），
//     必须降级表述，不能等同于"本发现复现的就是这个漏洞"。
//
// 这个结构只承载第一条来源，供报告层做优先级判定。
type FindingPOCMeta struct {
	FindingID  int64
	TemplateID string
	Name       string
	CVEs       []string
	CWEs       []string
	CVSS       *float64
}

// FindingPOCMetas 批量取 finding → 命中模板的元数据，只保留带 CVE 编号的模板。
//
// 一次查询覆盖整份报告，避免逐条 finding 打库。没有模板关联的 finding
// （agent 手工验证的越权/业务逻辑漏洞）不会出现在返回的 map 里——那些本就不对应已知 CVE。
func (d *DB) FindingPOCMetas(findingIDs []int64) (map[int64][]FindingPOCMeta, error) {
	out := map[int64][]FindingPOCMeta{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	ids := make([]int64, 0, len(findingIDs))
	seen := map[int64]bool{}
	for _, id := range findingIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return out, nil
	}

	// 同一个 finding 可能被多个模板命中（同一漏洞的多条检测路径），
	// 因此按 finding_id 聚成列表而不是取单条。
	rows, err := d.Query(`
SELECT r.finding_id, p.template_id, p.name, p.cve_id, p.cwe_id, p.cvss_score
FROM scan_task_results r
JOIN poc_templates p ON p.template_id = r.template_id
WHERE r.finding_id = ANY($1)
  AND COALESCE(p.cve_id, '') <> ''
ORDER BY r.finding_id, p.template_id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			fid    int64
			tplID  string
			name   string
			cveRaw string
			cweRaw string
			cvss   *float64
		)
		if err := rows.Scan(&fid, &tplID, &name, &cveRaw, &cweRaw, &cvss); err != nil {
			return nil, err
		}
		cves := splitIDList(cveRaw)
		if len(cves) == 0 {
			continue
		}
		out[fid] = append(out[fid], FindingPOCMeta{
			FindingID:  fid,
			TemplateID: tplID,
			Name:       name,
			CVEs:       cves,
			CWEs:       splitIDList(cweRaw),
			CVSS:       cvss,
		})
	}
	return out, rows.Err()
}

// splitIDList 把 poc_templates 里 "CVE-2021-44228,CVE-2021-45046" 这类
// 逗号分隔字段拆成去重、大写、有序的编号列表。
func splitIDList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	out := make([]string, 0, 2)
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
