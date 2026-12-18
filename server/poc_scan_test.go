package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/pocparse"
)

// 纯 POC 漏扫任务化后的行为：
//   - 目标数不设上限（原先一次只能 50 个）；
//   - 一个父任务汇总，每个目标一个子任务，子任务进 poc_run 队列；
//   - 默认 4 并发，与自动化漏扫（默认 8）互不挤占。

func newPocScanTestServer(t *testing.T) *Server {
	t.Helper()
	s, _ := newCredTestServer(t)
	s.scanMgr = newScanManager(s)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM scan_tasks WHERE name LIKE 'poc-scan-%'`) })
	return s
}

func mkPocScanTemplate(t *testing.T, pg *db.DB, shortID string) int64 {
	t.Helper()
	content := "id: " + shortID + "\nhttp:\n  - raw:\n      - |\n        GET /a HTTP/1.1\n        Host: {{Hostname}}\n"
	p, err := pg.CreatePOCTemplate(&pocparse.Template{
		TemplateID: shortID, Name: "poc-scan " + shortID, Severity: "high", Protocol: "http", Content: content,
	}, "poc-scan-test", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM poc_templates WHERE id=$1`, p.ID) })
	return p.ID
}

func postPocScan(t *testing.T, s *Server, payload any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/pocs/scan", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.pgScanPOCs(rec, req)
	return rec
}

// 120 个目标一次提交必须全部入队：50 上限已取消。
func TestPocScanCreatesTaskPerTargetWithoutLimit(t *testing.T) {
	s := newPocScanTestServer(t)
	pg := s.m.pg
	pocID := mkPocScanTemplate(t, pg, "poc-scan-limit")

	targets := make([]string, 0, 120)
	for i := 0; i < 120; i++ {
		targets = append(targets, fmt.Sprintf("http://10.99.%d.%d/", i/250+1, i%250+1))
	}
	rec := postPocScan(t, s, map[string]any{
		"ids": []int64{pocID}, "targets": targets, "name": "poc-scan-limit",
	})
	if rec.Code != 201 {
		t.Fatalf("应创建成功（201），实际 %d：%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Task          db.ScanTask `json:"task"`
		TargetCount   int         `json:"target_count"`
		TemplateCount int         `json:"template_count"`
		Concurrency   int         `json:"concurrency"`
		QueueClass    string      `json:"queue_class"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.TargetCount != len(targets) {
		t.Fatalf("目标不设上限：应入队 %d 个，实际 %d", len(targets), resp.TargetCount)
	}
	if !resp.Task.IsGroup {
		t.Fatal("应建一个父任务汇总")
	}
	if resp.QueueClass != db.ScanQueueClassPocRun || resp.Concurrency != defaultPocRunConcurrency {
		t.Fatalf("应进 poc_run 队列且默认并发 %d，实际 %s/%d",
			defaultPocRunConcurrency, resp.QueueClass, resp.Concurrency)
	}

	var children, pocClass int
	if err := pg.QueryRow(`SELECT count(*), count(*) FILTER (WHERE queue_class=$2)
		FROM scan_tasks WHERE parent_id=$1`, resp.Task.ID, db.ScanQueueClassPocRun).
		Scan(&children, &pocClass); err != nil {
		t.Fatal(err)
	}
	if children != len(targets) || pocClass != len(targets) {
		t.Fatalf("子任务数/队列分类不对：children=%d poc_run=%d", children, pocClass)
	}
}

// 没有选择 POC 或没有目标时仍然要在创建阶段拒绝。
func TestPocScanRejectsEmptyInput(t *testing.T) {
	s := newPocScanTestServer(t)
	if rec := postPocScan(t, s, map[string]any{"targets": []string{"http://10.99.0.1/"}}); rec.Code != 400 {
		t.Fatalf("未选 POC 应 400，实际 %d：%s", rec.Code, rec.Body.String())
	}
	pocID := mkPocScanTemplate(t, s.m.pg, "poc-scan-empty")
	if rec := postPocScan(t, s, map[string]any{"ids": []int64{pocID}}); rec.Code != 400 {
		t.Fatalf("没有目标应 400，实际 %d：%s", rec.Code, rec.Body.String())
	}
}

// 资产选择：Web 资产用 URL，只有 IP+端口的服务资产补 http://ip:port。
func TestPocTargetsFromAssets(t *testing.T) {
	s := newPocScanTestServer(t)
	pg := s.m.pg
	webID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://10.99.7.7:8080/"})
	if err != nil {
		t.Fatal(err)
	}
	svcID, err := pg.Assets().UpsertOtherService(db.UpsertOtherServiceReq{
		IP: "10.99.7.8", Port: 3306, ServiceName: "mysql",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Assets().DeleteByIDs([]int64{webID, svcID}) })

	got, err := pocTargetsFromAssets(pg, []int64{webID, svcID})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"http://10.99.7.7:8080": true, "http://10.99.7.8:3306": true}
	if len(got) != len(want) {
		t.Fatalf("资产展开结果不对：%v", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("意外的扫描目标：%s（全部 %v）", g, got)
		}
	}
	if out, err := pocTargetsFromAssets(pg, nil); err != nil || out != nil {
		t.Fatalf("空资产列表应返回 nil：%v %v", out, err)
	}
}

// 队列分类各占各的名额：poc_run 满了不影响 scan，反之亦然。
func TestScanManagerSlotsArePerQueueClass(t *testing.T) {
	s := newPocScanTestServer(t)
	m := s.scanMgr
	for i := 0; i < defaultPocRunConcurrency; i++ {
		if !m.acquireSlot(db.ScanQueueClassPocRun, defaultPocRunConcurrency) {
			t.Fatalf("poc_run 第 %d 个名额应可获取", i+1)
		}
	}
	if m.acquireSlot(db.ScanQueueClassPocRun, defaultPocRunConcurrency) {
		t.Fatal("poc_run 超过 4 个名额后不应再放行")
	}
	if !m.acquireSlot("scan", maxParallelScans) {
		t.Fatal("poc_run 满员不应挤占自动化漏扫队列")
	}
	m.releaseSlot("scan")
	for i := 0; i < defaultPocRunConcurrency; i++ {
		m.releaseSlot(db.ScanQueueClassPocRun)
	}
	if !m.acquireSlot(db.ScanQueueClassPocRun, defaultPocRunConcurrency) {
		t.Fatal("释放后应重新可获取")
	}
	m.releaseSlot(db.ScanQueueClassPocRun)
}

// 同步执行接口不再因为目标数拒绝（原先 50 个上限）。
func TestPocRunNoLongerRejectsManyTargets(t *testing.T) {
	s := newPocScanTestServer(t)
	pocID := mkPocScanTemplate(t, s.m.pg, "poc-run-many")
	targets := make([]string, 0, 80)
	for i := 0; i < 80; i++ {
		targets = append(targets, fmt.Sprintf("http://10.98.%d.%d/", i/250+1, i%250+1))
	}
	body, _ := json.Marshal(map[string]any{"ids": []int64{pocID}, "targets": targets})
	req := httptest.NewRequest(http.MethodPost, "/api/pocs/run", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.pgRunPOCs(rec, req)
	if rec.Code == 400 && bytes.Contains(rec.Body.Bytes(), []byte("单次最多")) {
		t.Fatalf("目标数不应再被拒绝：%s", rec.Body.String())
	}
}

// 无效目标不建子任务（否则它们会在执行时各自失败、白占队列名额），并在响应里报出跳过数。
func TestPocScanSkipsInvalidTargets(t *testing.T) {
	s := newPocScanTestServer(t)
	pg := s.m.pg
	pocID := mkPocScanTemplate(t, pg, "poc-scan-invalid")
	rec := postPocScan(t, s, map[string]any{
		"ids":     []int64{pocID},
		"targets": []string{"http://10.99.5.5/", ":::不是目标:::", "http://10.99.5.6/"},
		"name":    "poc-scan-invalid",
	})
	if rec.Code != 201 {
		t.Fatalf("应创建成功：%d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Task           db.ScanTask `json:"task"`
		TargetCount    int         `json:"target_count"`
		SkippedTargets int         `json:"skipped_targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.TargetCount != 2 || resp.SkippedTargets != 1 {
		t.Fatalf("应入队 2 个、跳过 1 个，实际 %d/%d", resp.TargetCount, resp.SkippedTargets)
	}
	var children int
	if err := pg.QueryRow(`SELECT count(*) FROM scan_tasks WHERE parent_id=$1`, resp.Task.ID).Scan(&children); err != nil {
		t.Fatal(err)
	}
	if children != 2 {
		t.Fatalf("子任务应为 2 个（无效目标不建），实际 %d", children)
	}
}

// 纯 POC 漏扫任务跑到「完成入库」为止：不自动派生深度利用/专项验证。
func TestAutoPostProcessDisabledForPocRunQueue(t *testing.T) {
	pocRun := &scanRun{task: &db.ScanTask{QueueClass: db.ScanQueueClassPocRun}}
	if pocRun.autoPostProcessEnabled() {
		t.Fatal("纯 POC 漏扫不应自动排队深度利用")
	}
	normal := &scanRun{task: &db.ScanTask{QueueClass: "scan"}}
	if !normal.autoPostProcessEnabled() {
		t.Fatal("自动化漏扫必须保持原有自动深挖行为")
	}
	legacy := &scanRun{task: &db.ScanTask{}}
	if !legacy.autoPostProcessEnabled() {
		t.Fatal("老任务（无队列分类）行为必须不变")
	}
}

// 队列分类只接受白名单，未知值回落 scan。
func TestNormalizeScanQueueClass(t *testing.T) {
	if got := db.NormalizeScanQueueClass(" POC_RUN "); got != db.ScanQueueClassPocRun {
		t.Fatalf("poc_run 应被识别，得到 %q", got)
	}
	for _, raw := range []string{"", "scan", "anything-else"} {
		if got := db.NormalizeScanQueueClass(raw); got != "scan" {
			t.Fatalf("%q 应回落 scan，得到 %q", raw, got)
		}
	}
}

// 自动化漏扫接口不接受请求体指定队列分类：否则调用方可以把自己塞进别的队列。
func TestCreateScanTaskIgnoresQueueClassFromRequest(t *testing.T) {
	s := newPocScanTestServer(t)
	body, _ := json.Marshal(map[string]any{
		"name": "poc-scan-classguard", "targets": []string{"http://10.99.9.9/"},
		"mode": "recon", "ports": "web", "queue_class": db.ScanQueueClassPocRun,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/scans", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.createScanTask(rec, req)
	if rec.Code != 201 {
		t.Fatalf("应创建成功：%d %s", rec.Code, rec.Body.String())
	}
	var created db.ScanTask
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.QueueClass != "scan" {
		t.Fatalf("请求体不应决定队列分类，得到 %q", created.QueueClass)
	}
}
