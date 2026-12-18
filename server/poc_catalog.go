package server

import (
	"net/http"
	"strings"

	"github.com/Domren/jingwei/db"
)

// pocCatalogHandler GET /api/pocs/catalog：按厂商/分类/指纹检索本土 POC 目录。
func (s *Server) pocCatalogHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	f := db.POCCatalogFilter{
		Query:       strings.TrimSpace(q.Get("q")),
		Vendor:      strings.TrimSpace(q.Get("vendor")),
		Category:    strings.TrimSpace(q.Get("category")),
		Fingerprint: strings.TrimSpace(q.Get("fingerprint")),
		Confidence:  strings.TrimSpace(q.Get("confidence")),
		Page:        atoiDefault(q.Get("page"), 0),
		Size:        atoiDefault(q.Get("size"), 50),
	}
	items, total, err := pg.ListPOCCatalog(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total})
}

func (s *Server) pocCatalogSummaryHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	sum, err := pg.POCCatalogSummary()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, sum)
}

// pocCatalogSetEnable POST /api/pocs/catalog/enable {"template_id":"...","enabled":true|false}
func (s *Server) pocCatalogSetEnable(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		TemplateID string `json:"template_id"`
		Enabled    *bool  `json:"enabled"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.TemplateID) == "" || req.Enabled == nil {
		writeErr(w, 400, "需要 template_id 与 enabled")
		return
	}
	if err := pg.UpdatePOCCatalogEnabled(req.TemplateID, *req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "template_id": req.TemplateID, "enabled": *req.Enabled})
}
