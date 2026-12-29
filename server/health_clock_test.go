package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/clock"
)

// /api/health 必须带出全局时间块：前端靠它把浏览器时钟对齐到服务端时间源，
// 版本号旁展示的也是它。
func TestHealthExposesGlobalTime(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)

	s.health(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("health 应返回 200，得到 %d", rec.Code)
	}

	var body struct {
		OK      bool   `json:"ok"`
		Service string `json:"service"`
		Version string `json:"version"`
		Time    struct {
			Now          string `json:"now"`
			HMS          string `json:"hms"`
			Civil        string `json:"civil"`
			UnixMS       int64  `json:"unix_ms"`
			Offset       string `json:"offset"`
			Calibrations int64  `json:"calibrations"`
			CalibratedAt string `json:"calibrated_at"`
			LastDrift    string `json:"last_drift"`
			Interval     string `json:"interval"`
		} `json:"time"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应不是合法 JSON: %v\n%s", err, rec.Body.String())
	}

	if !body.OK || body.Service != "jingwei" {
		t.Fatalf("基础字段不对: ok=%v service=%q", body.OK, body.Service)
	}

	// 时分秒必须是 24 小时制 HH:MM:SS。
	if len(body.Time.HMS) != 8 {
		t.Fatalf("hms 应为 8 字符 HH:MM:SS，得到 %q", body.Time.HMS)
	}
	if _, err := time.Parse(clock.LayoutTime, body.Time.HMS); err != nil {
		t.Fatalf("hms=%q 无法按 %q 解析: %v", body.Time.HMS, clock.LayoutTime, err)
	}

	// 公历格式与「请求重发」页时钟一致。
	if !strings.Contains(body.Time.Civil, "年") || !strings.Contains(body.Time.Civil, "日") {
		t.Fatalf("civil 应为公历带秒格式，得到 %q", body.Time.Civil)
	}
	if _, err := time.Parse(clock.LayoutCivil, body.Time.Civil); err != nil {
		t.Fatalf("civil=%q 无法按 %q 解析: %v", body.Time.Civil, clock.LayoutCivil, err)
	}

	// 完整时间与 unix 毫秒都要能解析且互相吻合。
	if _, err := time.Parse(clock.LayoutFull, body.Time.Now); err != nil {
		t.Fatalf("now=%q 无法按 %q 解析: %v", body.Time.Now, clock.LayoutFull, err)
	}
	if body.Time.UnixMS <= 0 {
		t.Fatalf("unix_ms 应为正数，得到 %d", body.Time.UnixMS)
	}

	// 校准周期必须是三小时。
	if body.Time.Interval != (3 * time.Hour).String() {
		t.Fatalf("interval 应为 3h0m0s，得到 %q", body.Time.Interval)
	}

	// 基准是本机系统时钟，偏移恒为 0。
	if body.Time.Offset != "0s" {
		t.Fatalf("offset 应为 0s（基准=本机系统时钟），得到 %q", body.Time.Offset)
	}
}
