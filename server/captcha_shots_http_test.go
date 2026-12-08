package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/intercept"
)

func solidPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for x := 0; x < w; x++ {
		for y := 0; y < h; y++ {
			img.Set(x, y, color.RGBA{R: 90, G: 90, B: 90, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

// 新端点端到端：写入 → 列表（元数据 + cap）→ 取图（PNG 原字节）→ 不存在时 404。
func TestCaptchaShotsHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.OpenTestSchema(dsn, "jingwei_test_server")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("captcha-shots-test-key")}
	h := s.Handler()
	token, err := testAuthToken(t, s)
	if err != nil {
		t.Fatalf("token: %v", err)
	}

	const company = "HTTP-截图企业"
	_, _ = d.Exec(`DELETE FROM captcha_screenshots WHERE company = $1`, company)
	t.Cleanup(func() { d.Exec(`DELETE FROM captcha_screenshots WHERE company = $1`, company) })

	raw := solidPNG(t, 300, 120)
	s.saveCaptchaScreenshot(&db.CaptchaShot{
		Source: "icp", Company: company, Attempt: 1, Kind: "drag",
		Mode: "页内灰方块", Distance: 211, Image: raw,
	})

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := get("/api/captcha/shots?limit=10&source=icp")
	if rec.Code != 200 {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Items []db.CaptchaShotRow `json:"items"`
		Total int                 `json:"total"`
		Cap   int                 `json:"cap"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("list json: %v", err)
	}
	if list.Cap != db.CaptchaScreenshotCap {
		t.Fatalf("cap 应回 %d，实际 %d", db.CaptchaScreenshotCap, list.Cap)
	}
	if list.Total < 1 || len(list.Items) == 0 {
		t.Fatalf("列表为空：total=%d", list.Total)
	}
	var id int64
	for _, it := range list.Items {
		if it.Company == company {
			id = it.ID
			if it.Width != 300 || it.Height != 120 || it.Kind != "drag" || it.Distance != 211 {
				t.Fatalf("元数据错: %+v", it)
			}
		}
	}
	if id == 0 {
		t.Fatal("新截图不在列表里")
	}

	rec = get(fmt.Sprintf("/api/captcha/shots/%d", id))
	if rec.Code != 200 {
		t.Fatalf("image status=%d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("Content-Type 应为 image/png，实际 %q", ct)
	}
	if !bytes.Equal(rec.Body.Bytes(), raw) {
		t.Fatalf("回图字节不一致：%d vs %d", rec.Body.Len(), len(raw))
	}

	if rec = get("/api/captcha/shots/999999999"); rec.Code != 404 {
		t.Fatalf("不存在的 id 应 404，实际 %d", rec.Code)
	}
}

// 滑块求解接口也要留图：即使求解失败（空白图必然失败/或勉强成功），
// 都必须有一行 slider-api 截图落库——「滑块截图没进库」就是这条路径漏的。
func TestSliderCaptchaPersistsScreenshot(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.OpenTestSchema(dsn, "jingwei_test_server")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("captcha-slider-test-key")}
	h := s.Handler()
	token, err := testAuthToken(t, s)
	if err != nil {
		t.Fatalf("token: %v", err)
	}

	before := 0
	if err := d.QueryRow(`SELECT COUNT(*) FROM captcha_screenshots WHERE source='slider-api'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	bg := base64.StdEncoding.EncodeToString(solidPNG(t, 320, 160))
	pc := base64.StdEncoding.EncodeToString(solidPNG(t, 64, 64))
	body := fmt.Sprintf(`{"background":"data:image/png;base64,%s","piece":"data:image/png;base64,%s"}`, bg, pc)
	req := httptest.NewRequest(http.MethodPost, "/api/captcha/slider", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 && rec.Code != 422 {
		t.Fatalf("solver 应答异常: %d %s", rec.Code, rec.Body.String())
	}

	after := 0
	if err := d.QueryRow(`SELECT COUNT(*) FROM captcha_screenshots WHERE source='slider-api'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after <= before {
		t.Fatalf("求解请求没有留图：before=%d after=%d（HTTP %d）", before, after, rec.Code)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM captcha_screenshots WHERE source='slider-api'`) })
}
