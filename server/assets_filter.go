package server

// assets_filter.go —— 资产搜索 / 筛选 / 导出的 HTTP 层。
//
// 三个端点：
//
//	GET /api/assets/filter          结构化筛选分页（列表用）
//	GET /api/assets/filter/facets   筛选器可选值与计数（下拉框用）
//	GET /api/assets/export          按同一套筛选条件导出 CSV
//
// 列表与导出共用 parseAssetFilter，保证「导出的就是页面上筛出来的」。

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
)

// maxAssetExportRows 是单次导出的行数硬上限。
// 资产表 16 万行，全量导出 CSV 约 60-80MB；限 5 万行让单次导出保持在可下载范围，
// 需要更多时应先用筛选条件收窄。
const maxAssetExportRows = 50000

// parseAssetFilter 从 query 解析筛选条件。
func parseAssetFilter(q map[string][]string) db.AssetFilter {
	get := func(k string) string {
		if v, ok := q[k]; ok && len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	f := db.AssetFilter{
		Keyword:     get("q"),
		Type:        get("type"),
		ValueTier:   get("value_tier"),
		StatusClass: get("status_class"),
		Tech:        get("tech"),
		ServiceType: get("service_type"),
		Honeypot:    get("honeypot"),
		Sort:        get("sort"),
	}
	if v, err := strconv.ParseInt(get("company_id"), 10, 64); err == nil {
		f.CompanyID = v
	}
	if v, err := strconv.ParseInt(get("task_id"), 10, 64); err == nil {
		f.TaskID = v
	}
	if v, err := strconv.Atoi(get("port")); err == nil {
		f.Port = v
	}
	f.HasFinding = get("has_finding") == "1" || get("has_finding") == "true"
	return f
}

// =====================================================================
// GET /api/assets/filter
// =====================================================================

func (s *Server) listAssetsFiltered(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	f := parseAssetFilter(q)

	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if limit <= 0 {
		limit = defaultAssetPageSize
	} else if limit > maxAssetPageSize {
		limit = maxAssetPageSize
	}
	if offset < 0 {
		offset = 0
	}

	total, err := as.CountFiltered(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rows := []*db.AssetRow{}
	if offset < total {
		rows, err = as.QueryFiltered(f, limit, offset)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{
		"count":   len(rows),
		"total":   total,
		"assets":  rows,
		"filter":  f,
		"limit":   limit,
		"offset":  offset,
		"has_more": offset+len(rows) < total,
	})
}

// =====================================================================
// GET /api/assets/filter/facets
// =====================================================================

func (s *Server) assetFilterFacets(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	facets, err := as.AssetFilterFacets()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, facets)
}

// =====================================================================
// GET /api/assets/export
// =====================================================================

// assetExportColumns 是导出列（顺序即 CSV 列序）。
// 刻意包含归属企业名——「什么资产归属什么单位」是导出后最常被问的问题。
var assetExportColumns = []struct {
	Header string
	Get    func(*db.AssetRow) string
}{
	{"ID", func(a *db.AssetRow) string { return strconv.FormatInt(a.ID, 10) }},
	{"类型", func(a *db.AssetRow) string { return a.Type }},
	{"归属单位", func(a *db.AssetRow) string { return a.CompanyName }},
	{"域名", func(a *db.AssetRow) string { return a.Domain }},
	{"根域名", func(a *db.AssetRow) string { return a.RootDomain }},
	{"IP", func(a *db.AssetRow) string { return a.IP }},
	{"C段", func(a *db.AssetRow) string { return a.CSegment }},
	{"端口", func(a *db.AssetRow) string {
		if a.Port == nil {
			return ""
		}
		return strconv.Itoa(*a.Port)
	}},
	{"URL", func(a *db.AssetRow) string { return a.URL }},
	{"服务类型", func(a *db.AssetRow) string { return a.ServiceType }},
	{"服务名", func(a *db.AssetRow) string { return a.ServiceName }},
	{"页面标题", func(a *db.AssetRow) string { return a.PageTitle }},
	{"状态码", func(a *db.AssetRow) string {
		if a.StatusCode == nil {
			return ""
		}
		return strconv.Itoa(*a.StatusCode)
	}},
	{"内容长度", func(a *db.AssetRow) string {
		if a.ContentLength == nil {
			return ""
		}
		return strconv.FormatInt(*a.ContentLength, 10)
	}},
	{"技术栈", func(a *db.AssetRow) string { return strings.Join(a.Technologies, " | ") }},
	{"ICP备案", func(a *db.AssetRow) string { return a.ICP }},
	{"应用名", func(a *db.AssetRow) string { return a.AppName }},
	{"包名", func(a *db.AssetRow) string { return a.BundleID }},
	{"应用分类", func(a *db.AssetRow) string { return a.Category }},
	{"应用ICP", func(a *db.AssetRow) string { return a.AppICP }},
	{"记录类型", func(a *db.AssetRow) string { return a.RecordType }},
	{"记录值", func(a *db.AssetRow) string { return strings.Join(a.RecordValue, " | ") }},
	{"绑定域名", func(a *db.AssetRow) string { return strings.Join(a.BoundDomains, " | ") }},
	{"开放端口", func(a *db.AssetRow) string {
		parts := make([]string, 0, len(a.OpenPorts))
		for _, p := range a.OpenPorts {
			port := ""
			svc := ""
			if v, ok := p["port"]; ok {
				port = fmt.Sprintf("%v", v)
			}
			if v, ok := p["service"]; ok {
				svc = fmt.Sprintf("%v", v)
			}
			if svc != "" {
				parts = append(parts, port+"/"+svc)
			} else if port != "" {
				parts = append(parts, port)
			}
		}
		return strings.Join(parts, " | ")
	}},
	{"请求方法", func(a *db.AssetRow) string { return a.Method }},
	{"证书指纹", func(a *db.AssetRow) string { return a.CertFingerprint }},
	{"聚类键", func(a *db.AssetRow) string { return a.ClusterKey }},
	{"漏洞数", func(a *db.AssetRow) string { return strconv.Itoa(a.FindingCount) }},
	{"关联任务", func(a *db.AssetRow) string {
		parts := make([]string, 0, len(a.TaskIDs))
		for _, id := range a.TaskIDs {
			parts = append(parts, strconv.FormatInt(id, 10))
		}
		return strings.Join(parts, ",")
	}},
	{"最近发现", func(a *db.AssetRow) string { return a.LastSeen }},
}

func (s *Server) exportAssets(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	f := parseAssetFilter(q)

	// 导出格式：默认 csv；json 便于二次处理。
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeErr(w, http.StatusBadRequest, "format 仅支持 csv 或 json")
		return
	}

	total, err := as.CountFiltered(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	limit := maxAssetExportRows
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 && v < limit {
		limit = v
	}

	rows, err := as.ExportFiltered(f, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 只导出选中项时，ids 优先于筛选条件。
	if idsRaw := strings.TrimSpace(q.Get("ids")); idsRaw != "" {
		want := map[int64]bool{}
		for _, part := range strings.Split(idsRaw, ",") {
			if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
				want[id] = true
			}
		}
		if len(want) > 0 {
			kept := make([]*db.AssetRow, 0, len(want))
			for _, row := range rows {
				if want[row.ID] {
					kept = append(kept, row)
				}
			}
			rows = kept
		}
	}

	truncated := total > len(rows)
	stamp := time.Now().Format("20060102-150405")

	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="jingwei-assets-%s.json"`, stamp))
		writeJSON(w, 200, map[string]any{
			"total":     total,
			"exported":  len(rows),
			"truncated": truncated,
			"filter":    f,
			"assets":    rows,
		})
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="jingwei-assets-%s.csv"`, stamp))
	// UTF-8 BOM：Excel 不认无 BOM 的 UTF-8，中文会变乱码。
	w.WriteHeader(200)
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})

	cw := csv.NewWriter(w)
	header := make([]string, 0, len(assetExportColumns)+1)
	for _, c := range assetExportColumns {
		header = append(header, c.Header)
	}
	header = append(header, "导出说明")
	if err := cw.Write(header); err != nil {
		return
	}
	for _, row := range rows {
		rec := make([]string, 0, len(assetExportColumns)+1)
		for _, c := range assetExportColumns {
			rec = append(rec, c.Get(row))
		}
		if truncated {
			rec = append(rec, fmt.Sprintf("结果共 %d 条，本次仅导出前 %d 条", total, len(rows)))
		} else {
			rec = append(rec, "")
		}
		if err := cw.Write(rec); err != nil {
			return
		}
	}
	cw.Flush()
}
