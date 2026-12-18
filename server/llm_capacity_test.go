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

// 容量口径：覆盖表优先，缺省回落全局默认；非法项被丢弃而不是把整个调度带崩。
func TestProfileCapacityOverride(t *testing.T) {
	overrides := map[int64]int{12: 4, 14: 4}
	if got := profileCapacity(12, overrides, 1); got != 4 {
		t.Fatalf("DSH-1 应按覆盖值 4，得到 %d", got)
	}
	if got := profileCapacity(3, overrides, 1); got != 1 {
		t.Fatalf("未覆盖的配置应回落默认 1，得到 %d", got)
	}
	if got := profileCapacity(12, nil, 2); got != 2 {
		t.Fatalf("空覆盖表应回落默认 2，得到 %d", got)
	}
}

func TestTasksPerLLMSettings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// 关闭必须排在清理之后：t.Cleanup 是后进先出，先注册关闭、再注册删除，
	// 删除才会先跑（用 defer m.Close() 会把连接先关掉，清理静默失败、设置残留）。
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m}
	// 开跑前先清干净：这些设置是全局的，上一次跑挂掉留下的值会让「未配置」断言失真。
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingTasksPerLLM, settingLLMTaskCapacity)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingTasksPerLLM, settingLLMTaskCapacity)
	})

	if got := s.tasksPerLLMDefault(); got != defaultTasksPerLiveLLM {
		t.Fatalf("未配置时应为默认 %d，得到 %d", defaultTasksPerLiveLLM, got)
	}
	if err := m.pg.SetSetting(settingTasksPerLLM, "4"); err != nil {
		t.Fatal(err)
	}
	if got := s.tasksPerLLMDefault(); got != 4 {
		t.Fatalf("应读到 4，得到 %d", got)
	}
	if err := m.pg.SetSetting(settingTasksPerLLM, "99"); err != nil {
		t.Fatal(err)
	}
	if got := s.tasksPerLLMDefault(); got != maxTasksPerLiveLLM {
		t.Fatalf("越界值应收敛到 %d，得到 %d", maxTasksPerLiveLLM, got)
	}

	if err := m.pg.SetSetting(settingLLMTaskCapacity, `{"12":4,"14":4,"bad":0,"x":99}`); err != nil {
		t.Fatal(err)
	}
	got := s.profileTaskCapacities()
	if len(got) != 2 || got[12] != 4 || got[14] != 4 {
		t.Fatalf("覆盖表解析不对：%+v", got)
	}
	if err := m.pg.SetSetting(settingLLMTaskCapacity, `不是 JSON`); err != nil {
		t.Fatal(err)
	}
	if n := len(s.profileTaskCapacities()); n != 0 {
		t.Fatalf("坏配置应按空表处理，得到 %d 项", n)
	}
}
