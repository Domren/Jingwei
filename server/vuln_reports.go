package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/internal/tmpstore"
	"github.com/Domren/jingwei/report"
)

// templateMime 是报告模板的字节类型（DOCX）。
const templateMime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

// maxReportTemplateUpload 限制模板上传请求体，防止未设界的 multipart 解析耗尽内存。
const maxReportTemplateUpload = 64 << 20 // 64 MiB

// builtinTemplateName 是内置默认模板的展示名。
const builtinTemplateName = "Jingwei 标准漏洞报告模板"

// ensureBuiltinTemplate 让库里的内置模板与二进制里的那一份保持一致。
//
// 「空库自愈」+「随版本替换」两件事合在一起做：模板是二进制里的资源，代码改了
// 版式（锚点、推断参数节）而库里还是上一版，导出的结构就会跟代码对不上——
// 这种不一致在界面上看不出来，只能靠这里按 hash 对齐。
// 幂等：hash 相同直接返回，不重复写字节、不动引用计数。
func (s *Server) ensureBuiltinTemplate() {
	if len(report.DefaultTemplateDOCX) == 0 || s.m.blobs == nil {
		return
	}
	sum := sha256.Sum256(report.DefaultTemplateDOCX)
	want := hex.EncodeToString(sum[:])
	if _, hash, legacy, err := s.m.pg.BuiltinReportTemplateRef(); err == nil {
		if hash == want {
			return
		}
		// 存量行（bytea 时代）或旧版模板：统一改写成本次的 blob 引用。
		if hash == "" && len(legacy) > 0 && bytes.Equal(legacy, report.DefaultTemplateDOCX) {
			// 字节就是同一份：只补 hash，省一次写盘。
			if obj, perr := s.m.blobs.Put(legacy, templateMime); perr == nil {
				if _, uerr := s.m.pg.UpsertBuiltinTemplateBlob(builtinTemplateName, obj.Hash, obj.Size); uerr != nil {
					_ = s.m.blobs.Release(obj.Hash)
					log.Printf("[report] 内置模板迁移到 blob 失败: %v", uerr)
				}
			}
			return
		}
	}
	obj, err := s.m.blobs.Put(report.DefaultTemplateDOCX, templateMime)
	if err != nil {
		log.Printf("[report] 初始化内置模板失败: %v", err)
		return
	}
	if _, err := s.m.pg.UpsertBuiltinTemplateBlob(builtinTemplateName, obj.Hash, obj.Size); err != nil {
		_ = s.m.blobs.Release(obj.Hash)
		log.Printf("[report] 初始化内置模板失败: %v", err)
	}
}

// templateBytes 按引用取出模板字节：hash 走 blob，存量行回退 bytea。
//
// 两者都没有时返回 nil（调用方据此回退内置模板），不返回错误——
// 「模板被删了」和「模板读不出来」在导出层的处理是一样的：用内置的重出。
func (s *Server) templateBytes(hash string, legacy []byte) []byte {
	if hash != "" && s.m.blobs != nil {
		rc, _, err := s.m.blobs.Open(hash)
		if err == nil {
			defer rc.Close()
			if data, rerr := io.ReadAll(rc); rerr == nil {
				return data
			}
		} else {
			log.Printf("[report] 模板字节缺失（hash=%s）: %v", hash, err)
		}
	}
	return legacy
}

func (s *Server) listReportTemplates(w http.ResponseWriter, r *http.Request) {
	s.ensureBuiltinTemplate()
	items, err := s.m.pg.ListReportTemplates()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"templates": items})
}

func (s *Server) uploadReportTemplate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxReportTemplateUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "解析上传失败或超出大小限制: "+err.Error())
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = "自定义模板"
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "缺少文件: "+err.Error())
		return
	}
	defer f.Close()
	if hdr.Size <= 0 || hdr.Size > 32<<20 {
		writeErr(w, 400, "模板文件大小须在 1B ~ 32MB 之间")
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, 32<<20))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Validate it is a ZIP-based DOCX with a document.xml part.
	if !validDOCXTemplate(data) {
		writeErr(w, 400, "不是有效的 DOCX 模板（缺少 word/document.xml）")
		return
	}
	// 强制结构：缺任何一个锚点都无法产出标准报告，直接拒绝上传。
	if missing := report.MissingTemplatePlaceholders(data); len(missing) > 0 {
		writeErr(w, 400, "模板不符合强制输出结构，缺少："+strings.Join(missing, "、"))
		return
	}
	obj, err := s.m.blobs.Put(data, templateMime)
	if err != nil {
		writeErr(w, 500, "模板入库失败: "+err.Error())
		return
	}
	t, err := s.m.pg.CreateReportTemplateBlob(name, obj.Hash, obj.Size)
	if err != nil {
		// 行没写成，刚写的字节就是孤儿：立刻撤销引用，别留在盘上说不清。
		_ = s.m.blobs.Release(obj.Hash)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, t)
}

func (s *Server) deleteReportTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "模板编号无效")
		return
	}
	if err := s.m.pg.DeleteReportTemplate(id); err != nil {
		if errors.Is(err, db.ErrReportTemplateNotFound) {
			writeErr(w, 404, "模板不存在或不允许删除内置模板")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

// autoReportName 是懒归档的落点：LLM 查出来的漏洞默认收进这份报告，
// 用户在「漏洞报告」栏打开就能看到，不必先去发现页手工勾选。
const autoReportName = "自动汇总（未归档发现）"

// autoArchiveAt 记录上次自动归档时间（unix 秒），30 秒内不重复扫，
// 避免每次列表请求都全表比对 finding。
var autoArchiveAt atomic.Int64

func (s *Server) listVulnReports(w http.ResponseWriter, r *http.Request) {
	// 懒归档：把还没进任何报告的有效发现收进「自动汇总」报告。
	// 失败不阻断列表（只是少了自动归档，用户仍可手工建报告）。
	if now := time.Now().Unix(); now-autoArchiveAt.Load() > 30 {
		autoArchiveAt.Store(now)
		if n, err := s.m.pg.ArchiveUnassignedFindings(autoReportName); err != nil {
			log.Printf("[vuln-report] 自动归档失败: %v", err)
		} else if n > 0 {
			log.Printf("[vuln-report] 自动归档 %d 条发现到「%s」", n, autoReportName)
		}
	}

	// 分页：?page=1&size=20。size<=0 表示全量（兼容不传参的旧调用方）。
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if page < 1 {
		page = 1
	}
	if size < 0 {
		size = 0
	}
	if size > 200 {
		size = 200
	}

	var (
		items []*db.VulnReport
		total int
		err   error
	)
	if size == 0 {
		items, err = s.m.pg.ListVulnReports()
		total = len(items)
	} else {
		items, err = s.m.pg.ListVulnReportsPage(size, (page-1)*size)
		if err == nil {
			total, err = s.m.pg.CountVulnReports()
		}
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"reports": items, "total": total, "page": page, "size": size})
}

func (s *Server) getVulnReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "报告编号无效")
		return
	}
	rep, err := s.m.pg.GetVulnReport(id)
	if err != nil {
		if errors.Is(err, db.ErrVulnReportNotFound) {
			writeErr(w, 404, "报告不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) createVulnReport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Name       string  `json:"name"`
		TemplateID *int64  `json:"template_id"`
		FindingIDs []int64 `json:"finding_ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		// 报告名就是导出文件名里的「企业名」段，留空时给一个可交付的默认值。
		name = "未命名企业"
	}
	rep, err := s.m.pg.CreateVulnReport(name, req.TemplateID, req.FindingIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, rep)
}

func (s *Server) updateVulnReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "报告编号无效")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Name       *string  `json:"name"`
		TemplateID *int64   `json:"template_id"`
		FindingIDs *[]int64 `json:"finding_ids"`
		Status     *string  `json:"status"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var ids []int64
	if req.FindingIDs != nil {
		ids = *req.FindingIDs
	}
	rep, err := s.m.pg.UpdateVulnReport(id, req.Name, req.TemplateID, ids, req.Status)
	if err != nil {
		if errors.Is(err, db.ErrVulnReportNotFound) {
			writeErr(w, 404, "报告不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) deleteVulnReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "报告编号无效")
		return
	}
	hashes, err := s.m.pg.DeleteVulnReportBlobs(id)
	if err != nil {
		if errors.Is(err, db.ErrVulnReportNotFound) {
			writeErr(w, 404, "报告不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	for _, h := range hashes {
		if s.m.blobs != nil {
			_ = s.m.blobs.Release(h)
		}
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

// resolveReportTemplate returns the DOCX template used for a report. A template
// that lacks the mandatory layout anchors is replaced by the built-in one, so
// every export keeps the fixed report structure regardless of uploads.
func (s *Server) resolveReportTemplate(rep *db.VulnReport) ([]byte, error) {
	var data []byte
	var err error
	if rep.TemplateID != nil && *rep.TemplateID > 0 {
		var hash string
		var legacy []byte
		_, hash, legacy, _, err = s.m.pg.GetReportTemplateRef(*rep.TemplateID)
		if err != nil {
			return nil, fmt.Errorf("读取报告模板失败: %w", err)
		}
		data = s.templateBytes(hash, legacy)
		if len(data) == 0 {
			data = report.DefaultTemplateDOCX
		}
	} else {
		_, hash, legacy, refErr := s.m.pg.BuiltinReportTemplateRef()
		if refErr == nil {
			data = s.templateBytes(hash, legacy)
		}
		if len(data) == 0 {
			data = report.DefaultTemplateDOCX
		}
	}
	if len(data) == 0 {
		return nil, errors.New("报告模板为空")
	}
	if missing := report.MissingTemplatePlaceholders(data); len(missing) > 0 {
		log.Printf("[report] 模板缺少强制结构锚点，回退内置模板: %v", missing)
		data = report.DefaultTemplateDOCX
	}
	return data, nil
}

// hydrateFindingAnalysis 把入库时固化的分析补充填到导出用 finding 上（D2）。
//
// 导出阶段没有任何 LLM 调用：读到什么就印什么。分析缺失只是少一段文字，
// 绝不能在这里「补一段」——那会让报告内容随导出次数变化。
func (s *Server) hydrateFindingAnalysis(fs []*db.DBFinding) {
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		if f != nil && f.ID > 0 {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	m, err := s.m.pg.FindAnalyses(ids)
	if err != nil {
		log.Printf("[report] 读取分析补充失败（按无分析渲染）: %v", err)
		return
	}
	for _, f := range fs {
		if f == nil {
			continue
		}
		if an, ok := m[f.ID]; ok {
			f.Analysis = an
		}
	}
}

// reportGeneratedAt 报告日期固定为「报告创建时刻」（本地时区、精确到秒）。
//
// 不能用导出时刻：同一份报告导出十次就是十个日期、十份字节、十个 hash，
// 报告就不再是「同一输入同一字节」的可复核交付物。取名也共用这个时间，
// 让「文件名里的日期」与「文档里的日期」永远一致。
func reportGeneratedAt(rep *db.VulnReport) time.Time {
	at := rep.CreatedAt
	if at.IsZero() {
		at = time.Now()
	}
	return at.In(report.ReportLocation()).Truncate(time.Second)
}

// renderVulnReportDOCX renders one report to DOCX bytes, reusing the same
// evidence pipeline as the 发现页导出 so URLs and steps come from real traffic.
func (s *Server) renderVulnReportDOCX(ctx context.Context, rep *db.VulnReport) ([]byte, error) {
	tplData, err := s.resolveReportTemplate(rep)
	if err != nil {
		return nil, err
	}
	var fs []*db.DBFinding
	if len(rep.FindingIDs) > 0 {
		fs, err = s.m.pg.ListFindingsForExport(db.FindingFilter{}, rep.FindingIDs)
		if err != nil {
			return nil, err
		}
	}
	// Same evidence pipeline as the 发现页导出: load the bound traffic
	// snapshots and fill any missing raw packets from the captured bytes. This
	// is what lets the summary table show concrete URL interface links and the
	// verification section show the platform's real reproduction steps.
	if len(fs) > 0 {
		stage, err := tmpstore.Make(s.m.dir, tmpstore.KindWork, "vuln-report-")
		if err != nil {
			return nil, fmt.Errorf("准备证据暂存目录失败: %w", err)
		}
		defer os.RemoveAll(stage)
		if err := s.evidenceStore().StageFindingsExport(ctx, fs, stage, true); err != nil {
			return nil, fmt.Errorf("加载证据失败: %w", err)
		}
		hydrateFindingRawHTTP(fs, stage)
		s.hydrateFindingAnalysis(fs)
	}
	out, err := report.RenderTemplateDOCX(tplData, report.TemplateDOCXInput{
		ReportName: rep.Name, GeneratedAt: reportGeneratedAt(rep), Findings: fs,
	})
	if err != nil {
		return nil, fmt.Errorf("生成报告失败: %w", err)
	}
	// D3：字节进 blob，库里留一行指针。正文条目数单独统计——附录里的未验证
	// 发现不构成交付结论，不能算进「这份报告写了几个漏洞」。
	verified := 0
	for _, f := range fs {
		if f != nil && f.EvidenceVerdict == "verified" {
			verified++
		}
	}
	s.recordReportArtifact(rep, out, verified)
	return out, nil
}

// reportArtifactMime 是报告留档的字节类型（DOCX）。
const reportArtifactMime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

// recordReportArtifact 把刚渲染出来的报告字节写进 blob 并登记一行（D3）。
//
// 失败只记日志：报告已经渲染成功，不能因为留档失败让操作员拿不到报告；
// 但反过来也绝不允许「先登记后写字节」——那会留下指向空路径的行。
func (s *Server) recordReportArtifact(rep *db.VulnReport, data []byte, findingCount int) {
	if s.m.blobs == nil || rep == nil {
		return
	}
	obj, err := s.m.blobs.Put(data, reportArtifactMime)
	if err != nil {
		log.Printf("[report] 报告留档失败（导出不受影响）: %v", err)
		return
	}
	_, err = s.m.pg.RecordReportArtifact(db.ReportArtifact{
		ReportID:     rep.ID,
		BlobHash:     obj.Hash,
		Size:         obj.Size,
		FindingCount: findingCount,
		TemplateID:   rep.TemplateID,
		GeneratedAt:  reportGeneratedAt(rep),
	})
	switch {
	case errors.Is(err, db.ErrReportArtifactExists):
		// 同一份字节已经留过档：撤销这次多出来的引用，避免引用计数虚高后永不归零。
		_ = s.m.blobs.Release(obj.Hash)
	case err != nil:
		_ = s.m.blobs.Release(obj.Hash)
		log.Printf("[report] 报告留档失败（导出不受影响）: %v", err)
	}
}

// exportVulnReport renders the report from its template and streams the DOCX.
func (s *Server) exportVulnReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "报告编号无效")
		return
	}
	rep, err := s.m.pg.GetVulnReport(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out, err := s.renderVulnReportDOCX(r.Context(), rep)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", contentDisposition(reportDocxFilename(rep, reportGeneratedAt(rep), 1), "report.docx"))
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(200)
	_, _ = w.Write(out)
}

// maxBatchReportExport caps one batch so a single request cannot pin the
// server on dozens of full evidence renders.
const maxBatchReportExport = 20

// batchExportVulnReports renders the selected reports and streams one ZIP.
func (s *Server) batchExportVulnReports(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ids := make([]int64, 0, len(req.IDs))
	seen := map[int64]bool{}
	for _, id := range req.IDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		writeErr(w, 400, "请选择要下载的报告")
		return
	}
	if len(ids) > maxBatchReportExport {
		writeErr(w, 400, fmt.Sprintf("一次最多导出 %d 份报告", maxBatchReportExport))
		return
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	used := map[string]bool{}
	at := report.Now()
	for _, id := range ids {
		rep, err := s.m.pg.GetVulnReport(id)
		if err != nil {
			_ = zw.Close()
			writeErr(w, 500, fmt.Sprintf("读取报告 %d 失败: %v", id, err))
			return
		}
		data, err := s.renderVulnReportDOCX(r.Context(), rep)
		if err != nil {
			_ = zw.Close()
			writeErr(w, 500, fmt.Sprintf("生成报告「%s」失败: %v", rep.Name, err))
			return
		}
		name := reportDocxFilename(rep, at, 1)
		for seq := 2; used[name]; seq++ {
			name = reportDocxFilename(rep, at, seq)
		}
		used[name] = true
		f, err := zw.Create(name)
		if err != nil {
			_ = zw.Close()
			writeErr(w, 500, err.Error())
			return
		}
		if _, err := f.Write(data); err != nil {
			_ = zw.Close()
			writeErr(w, 500, err.Error())
			return
		}
	}
	if err := zw.Close(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", contentDisposition(
		fmt.Sprintf("漏洞报告-批量-%s.zip", time.Now().Format("20060102")), "reports.zip"))
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(200)
	_, _ = w.Write(buf.Bytes())
}

var reUnsafeFilename = regexp.MustCompile(`[\\/:*?"<>|\r\n\t]+`)

// contentDisposition keeps the header ASCII-only and carries the real UTF-8
// filename in filename* (RFC 5987), so Chinese names survive the download.
func contentDisposition(filename, fallback string) string {
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, fallback, url.PathEscape(filename))
}

// 报告文件名死约束：时间-企业名-渗透测试报告.docx。企业名取报告名称（创建时可填
// 企业名或任务名），并去掉名称里重复的「渗透测试报告」后缀；同批重名时在企业名后
// 追加序号，仍保持「时间-企业名-渗透测试报告」结构。
const reportFilenameSuffix = "渗透测试报告"

func reportCompanyName(rep *db.VulnReport) string {
	name := strings.TrimSpace(rep.Name)
	name = reUnsafeFilename.ReplaceAllString(name, "_")
	name = strings.Trim(name, " ._-")
	for _, suffix := range []string{"渗透测试报告", "渗透测试", "测试报告", "报告"} {
		name = strings.TrimSuffix(name, suffix)
		name = strings.TrimRight(name, " ._-")
	}
	if name == "" {
		name = "未命名企业"
	}
	if r := []rune(name); len(r) > 40 {
		name = string(r[:40])
	}
	return name
}

// reportDocxFilename builds the mandated export name for one report.
func reportDocxFilename(rep *db.VulnReport, at time.Time, seq int) string {
	company := reportCompanyName(rep)
	if seq > 1 {
		company = fmt.Sprintf("%s%d", company, seq)
	}
	return fmt.Sprintf("%s-%s-%s.docx", at.Format("20060102"), company, reportFilenameSuffix)
}

func validDOCXTemplate(data []byte) bool {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			return true
		}
	}
	return false
}
