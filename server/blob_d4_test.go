package server

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Domren/jingwei/blob"
	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/report"
)

func d4Server(t *testing.T) (*Server, *db.DB, string) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	pg, err := db.OpenTestSchema(dsn, "jingwei_test_server")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	dir := t.TempDir()
	m := &Manager{pg: pg, dir: dir}
	bs, err := blob.NewStore(filepath.Join(dir, "blobs"), pg.DB)
	if err != nil {
		t.Fatal(err)
	}
	m.blobs = bs
	return &Server{m: m}, pg, dir
}

// D4：上传模板后库里没有大 bytea，字节在 blob 里，size 对得上。
func TestUploadTemplateStoresBytesInBlob(t *testing.T) {
	s, pg, dir := d4Server(t)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("name", "负责人给的模板")
	fw, err := mw.CreateFormFile("file", "vuln.docx")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(report.DefaultTemplateDOCX); err != nil {
		t.Fatal(err)
	}
	mw.Close()

	req := httptest.NewRequest("POST", "/api/report-templates", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	w := httptest.NewRecorder()
	s.uploadReportTemplate(w, req)
	if w.Code != 201 {
		t.Fatalf("upload status %d: %s", w.Code, w.Body.String())
	}

	items, err := pg.ListReportTemplates()
	if err != nil {
		t.Fatal(err)
	}
	var got *db.ReportTemplate
	for _, it := range items {
		if it.Name == "负责人给的模板" {
			got = it
		}
	}
	if got == nil {
		t.Fatal("uploaded template not listed")
	}
	if got.BlobHash == "" {
		t.Fatal("template has no blob hash")
	}
	if got.Size != len(report.DefaultTemplateDOCX) {
		t.Fatalf("template size = %d, want %d", got.Size, len(report.DefaultTemplateDOCX))
	}
	var byteaLen int64
	var data []byte
	if err := pg.QueryRow(`SELECT COALESCE(octet_length(file_data),0), file_data FROM report_templates WHERE id=$1`, got.ID).
		Scan(&byteaLen, &data); err != nil {
		t.Fatal(err)
	}
	if byteaLen != 0 || len(data) != 0 {
		t.Fatalf("template still carries bytea (%d bytes)，D4 要求库里不放大字段", byteaLen)
	}
	path := filepath.Join(dir, "blobs", got.BlobHash[:2], got.BlobHash+".bin")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("template bytes missing on disk: %v", err)
	}
	// 读路径：按 hash 取回字节，与上传内容逐字节一致。
	_, hash, legacy, _, err := pg.GetReportTemplateRef(got.ID)
	if err != nil {
		t.Fatal(err)
	}
	if data := s.templateBytes(hash, legacy); !bytes.Equal(data, report.DefaultTemplateDOCX) {
		t.Fatal("template bytes read back differ from upload")
	}
}

// D4：截图入 blob，库里 data 为空；带数据查询能按 hash 取回同一张图。
func TestFindingScreenshotStoredInBlob(t *testing.T) {
	s, pg, _ := d4Server(t)
	task, err := pg.CreateTask("shot blob", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(task.ID, 0, "XSS", "search", "medium", "回显未转义", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	purgeTaskFixture(t, pg, task.ID)

	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte("p"), 64)...)
	sid, err := s.saveFindingScreenshot(fid, "取证图", png)
	if err != nil {
		t.Fatal(err)
	}

	var hash, data string
	var size int64
	if err := pg.QueryRow(`SELECT COALESCE(blob_hash,''), COALESCE(data,''), size FROM finding_screenshots WHERE id=$1`, sid).
		Scan(&hash, &data, &size); err != nil {
		t.Fatal(err)
	}
	if hash == "" {
		t.Fatal("screenshot has no blob hash")
	}
	if data != "" {
		t.Fatalf("screenshot still stores base64 in PG (%d bytes)", len(data))
	}
	if size != int64(len(png)) {
		t.Fatalf("size = %d, want %d", size, len(png))
	}
	if obj, err := s.m.blobs.Stat(hash); err != nil || obj.Size != int64(len(png)) {
		t.Fatalf("blob object = %+v, err=%v", obj, err)
	}

	shots, err := pg.ListFindingScreenshots(fid, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(shots) != 1 {
		t.Fatalf("shots = %d, want 1", len(shots))
	}
	s.fillShotData(shots)
	back, err := base64.StdEncoding.DecodeString(shots[0].Data)
	if err != nil {
		t.Fatalf("hydrated data is not base64: %v", err)
	}
	if !bytes.Equal(back, png) {
		t.Fatal("bytes read back differ from the stored screenshot")
	}
}
