package server

import (
	"testing"
)

// 口径：一个存活 LLM 供两个任务。这里钉住动态回调的接入点与 0 值语义
// （全部失效时上限必须是 0，而不是回落到静态默认值偷偷继续跑）。
func TestDynamicConcurrencyOverride(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// 1) 未注入回调时用静态设置
	if err := m.SetConcurrency(true, 6); err != nil {
		t.Fatal(err)
	}
	if on, lim := m.ConcurrencyLimit(); !on || lim != 6 {
		t.Fatalf("static cap expected 6, got on=%v lim=%d", on, lim)
	}

	// 2) 注入动态回调：4 个存活 LLM → 8
	m.SetDynamicConcurrencyLimit(func() (int, bool) { return 8, true })
	if on, lim := m.ConcurrencyLimit(); !on || lim != 8 {
		t.Fatalf("dynamic cap expected 8, got on=%v lim=%d", on, lim)
	}

	// 3) 全部 LLM 失效 → 0（合法值，必须如实返回，不能被静态值兜底）
	m.SetDynamicConcurrencyLimit(func() (int, bool) { return 0, true })
	if on, lim := m.ConcurrencyLimit(); !on || lim != 0 {
		t.Fatalf("exhausted pool must yield cap 0, got on=%v lim=%d", on, lim)
	}

	// 4) ok=false 时回落静态设置（数据库抖动等"无法判定"的情形）
	m.SetDynamicConcurrencyLimit(func() (int, bool) { return 0, false })
	if on, lim := m.ConcurrencyLimit(); !on || lim != 6 {
		t.Fatalf("undecidable callback must fall back to static 6, got on=%v lim=%d", on, lim)
	}

	// 5) 移除回调恢复静态
	m.SetDynamicConcurrencyLimit(nil)
	if on, lim := m.ConcurrencyLimit(); !on || lim != 6 {
		t.Fatalf("nil callback must restore static 6, got on=%v lim=%d", on, lim)
	}
}
