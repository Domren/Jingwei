package db

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"testing"
)

// captchaTestDB 用一个独立 schema 跑这些用例：上限覆盖测试会整表清空，
// 绝不能碰开发库 public schema 里的真实截图。
func captchaTestDB(t *testing.T) *DB {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := OpenTestSchema(dsn, "jingwei_test_captcha")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func tinyPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for x := 0; x < w; x++ {
		for y := 0; y < h; y++ {
			img.Set(x, y, color.RGBA{R: 128, G: 200, B: 64, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

// 验证码截图入库：元数据（宽高/字节数）由图片本身推出来，列表不带 image，
// 取图能拿回原始字节。
func TestCaptchaScreenshotSaveListGet(t *testing.T) {
	d := captchaTestDB(t)
	_, _ = d.Exec(`DELETE FROM captcha_screenshots WHERE company = '测试企业-截图'`)
	t.Cleanup(func() { d.Exec(`DELETE FROM captcha_screenshots WHERE company = '测试企业-截图'`) })

	raw := tinyPNG(t, 120, 40)
	id, dropped, err := d.SaveCaptchaScreenshot(&CaptchaShot{
		Source: "icp", Company: "测试企业-截图", Attempt: 2, Kind: "drag",
		Mode: "页内灰方块", Distance: 188, Image: raw,
		Meta: json.RawMessage(`{"note":"unit"}`),
	})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if id <= 0 {
		t.Fatalf("expect id > 0, got %d", id)
	}
	if dropped != 0 {
		t.Logf("dropped=%d (库内已有超过上限的存量时属正常)", dropped)
	}

	items, total, err := d.ListCaptchaScreenshots(50, "icp")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var found *CaptchaShotRow
	for i := range items {
		if items[i].ID == id {
			found = &items[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("新截图未出现在列表里（total=%d）", total)
	}
	if found.Width != 120 || found.Height != 40 {
		t.Fatalf("宽高应由 PNG 推出 120x40，实际 %dx%d", found.Width, found.Height)
	}
	if found.Bytes != len(raw) {
		t.Fatalf("字节数应为 %d，实际 %d", len(raw), found.Bytes)
	}
	if found.Distance != 188 || found.Kind != "drag" {
		t.Fatalf("元数据错：distance=%d kind=%s", found.Distance, found.Kind)
	}

	img, meta, err := d.GetCaptchaScreenshot(id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(img, raw) {
		t.Fatalf("取回的图片字节与写入不一致：%d vs %d", len(img), len(raw))
	}
	if meta.Company != "测试企业-截图" {
		t.Fatalf("company 错：%s", meta.Company)
	}
}

// 上限覆盖：库里超过 CaptchaScreenshotCap 时，再写一张会把最旧的整段删掉，
// 总量始终等于上限，且最新一张一定还在。
func TestCaptchaScreenshotCapOverwrite(t *testing.T) {
	d := captchaTestDB(t)
	const company = "测试企业-覆盖"
	_, _ = d.Exec(`DELETE FROM captcha_screenshots WHERE company = $1`, company)
	t.Cleanup(func() { d.Exec(`DELETE FROM captcha_screenshots WHERE company = $1`, company) })

	// 先清到 0，再批量灌到上限 + 3（直插 SQL，跳过逐张写盘逻辑）。
	if _, err := d.Exec(`DELETE FROM captcha_screenshots`); err != nil {
		t.Fatalf("clean: %v", err)
	}
	raw := tinyPNG(t, 8, 8)
	if _, err := d.Exec(`
INSERT INTO captcha_screenshots (source, company, kind, image, bytes)
SELECT 'bulk-test', $1, 'seed', $2, $3 FROM generate_series(1, $4)`,
		company, raw, len(raw), CaptchaScreenshotCap+3); err != nil {
		t.Fatalf("bulk insert: %v", err)
	}
	var before int
	if err := d.QueryRow(`SELECT COUNT(*) FROM captcha_screenshots`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != CaptchaScreenshotCap+3 {
		t.Fatalf("铺垫失败：期望 %d 行，实际 %d", CaptchaScreenshotCap+3, before)
	}

	id, dropped, err := d.SaveCaptchaScreenshot(&CaptchaShot{
		Source: "icp", Company: company, Kind: "drag", Image: raw,
	})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	var after int
	if err := d.QueryRow(`SELECT COUNT(*) FROM captcha_screenshots`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != CaptchaScreenshotCap {
		t.Fatalf("覆盖后总量应为 %d，实际 %d", CaptchaScreenshotCap, after)
	}
	if dropped <= 0 {
		t.Fatalf("应报告被覆盖的条数，实际 %d", dropped)
	}
	var exists bool
	if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM captcha_screenshots WHERE id=$1)`, id).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("最新一张被误删")
	}
}

// ICP 留痕要带来源与任务号，回放时能追到「谁在哪个任务里查的」。
func TestICPQueryRecordSourceTask(t *testing.T) {
	d := captchaTestDB(t)
	const company = "测试企业-留痕"
	_, _ = d.Exec(`DELETE FROM icp_queries WHERE company = $1`, company)
	t.Cleanup(func() { d.Exec(`DELETE FROM icp_queries WHERE company = $1`, company) })

	rec := &ICPQueryRecord{
		Company: company, QueryName: company, Total: 2, Domains: []string{"a.example.cn"},
		Registered: 1, Source: "prescan", TaskID: 424242,
		Records: json.RawMessage(`[{"siteDomain":"a.example.cn"}]`),
	}
	if err := d.SaveICPQuery(rec); err != nil {
		t.Fatalf("save: %v", err)
	}
	items, _, err := d.ListICPQueriesPage(1, 50, "all")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var got *ICPQueryRecord
	for i := range items {
		if items[i].Company == company {
			got = &items[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("留痕未出现在回放里")
	}
	if got.Source != "prescan" || got.TaskID != 424242 {
		t.Fatalf("来源/任务号丢失：source=%q task_id=%d", got.Source, got.TaskID)
	}
	if len(got.Domains) != 1 || got.Domains[0] != "a.example.cn" {
		t.Fatalf("域名丢失：%v", got.Domains)
	}
	if len(got.Records) == 0 {
		t.Fatalf("records 明细丢失")
	}
}
