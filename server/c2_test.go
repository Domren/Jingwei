package server

import (
	"context"
	"testing"
	"time"
)

// TestJitteredDelayStaysInBand 抖动必须落在 base 的 ±percent% 之内，
// 既不能为 0（等于没抖动）也不能跑飞。
func TestJitteredDelayStaysInBand(t *testing.T) {
	base := 60 * time.Second
	for _, pct := range []int{0, 10, 20, 50, 90} {
		lo := time.Duration(float64(base) * (1 - float64(pct)/100.0))
		hi := time.Duration(float64(base) * (1 + float64(pct)/100.0))
		for i := 0; i < 200; i++ {
			got := jitteredDelay(base, pct)
			if got < time.Second {
				t.Fatalf("pct=%d 抖动结果 %v 小于 1 秒", pct, got)
			}
			// pct=0 时应精确等于 base。
			if pct == 0 && got != base {
				t.Fatalf("pct=0 时应无抖动，got %v want %v", got, base)
			}
			if pct > 0 && (got < lo || got > hi) {
				t.Fatalf("pct=%d 抖动越界: got %v, 期望在 [%v, %v]", pct, got, lo, hi)
			}
		}
	}
}

// TestJitteredDelayIsNotConstant 抖动必须真的产生变化：固定周期回连
// 在流量侧会被按周期建基线，抖动才有意义。
func TestJitteredDelayIsNotConstant(t *testing.T) {
	base := 60 * time.Second
	seen := map[time.Duration]bool{}
	for i := 0; i < 50; i++ {
		seen[jitteredDelay(base, 20)] = true
	}
	if len(seen) < 10 {
		t.Fatalf("抖动结果只有 %d 种，几乎是固定值", len(seen))
	}
}

// TestJitteredDelayClampsInvalid 非法输入要有兜底，不能返回 0 或负数
// （那会让调度循环空转、把目标打爆）。
func TestJitteredDelayClampsInvalid(t *testing.T) {
	if got := jitteredDelay(0, 20); got < time.Second {
		t.Errorf("base=0 应回落到默认值，got %v", got)
	}
	if got := jitteredDelay(-5*time.Second, 20); got < time.Second {
		t.Errorf("base 为负应回落到默认值，got %v", got)
	}
	// 抖动比例超过 90% 要被夹住，否则间隔可能趋近 0。
	got := jitteredDelay(10*time.Second, 500)
	if got < time.Second {
		t.Errorf("超大抖动比例应被夹住，got %v", got)
	}
}

// TestC2ValidateAgentInput 入参校验：webshell 必填，节奏参数要在范围内。
func TestC2ValidateAgentInput(t *testing.T) {
	cases := []struct {
		name    string
		in      C2CreateAgentInput
		wantErr bool
	}{
		{"正常", C2CreateAgentInput{WebshellID: 1, SleepSeconds: 60, JitterPercent: 20}, false},
		{"缺 webshell", C2CreateAgentInput{SleepSeconds: 60}, true},
		{"sleep 为负", C2CreateAgentInput{WebshellID: 1, SleepSeconds: -1}, true},
		{"sleep 过大", C2CreateAgentInput{WebshellID: 1, SleepSeconds: 86401}, true},
		{"jitter 为负", C2CreateAgentInput{WebshellID: 1, JitterPercent: -1}, true},
		{"jitter 过大", C2CreateAgentInput{WebshellID: 1, JitterPercent: 91}, true},
		{"sleep=0 走默认", C2CreateAgentInput{WebshellID: 1, SleepSeconds: 0, JitterPercent: 0}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			err := c2ValidateAgentInput(&in)
			if tc.wantErr && err == nil {
				t.Errorf("应报错，实际通过")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("不应报错，实际: %v", err)
			}
		})
	}
}

// TestC2SchedulerStartStop 调度器要能起、能停，重复起同一个 agent 不会叠两个循环。
func TestC2SchedulerStartStop(t *testing.T) {
	s := &c2Scheduler{running: map[int64]context.CancelFunc{}}
	if s.isRunning(1) {
		t.Error("未启动时 isRunning 应为 false")
	}

	// db/server 缺失时必须拒绝启动：调度循环第一步就查库，nil 会 panic。
	s.start(context.Background(), 1, nil)
	if s.isRunning(1) {
		t.Error("db 为 nil 时不应启动调度循环")
	}

	s.server = &Server{}
	s.start(context.Background(), 1, nil)
	if s.isRunning(1) {
		t.Error("db 仍为 nil 时不应启动调度循环")
	}

	// 正常路径用真实 db 由集成测试覆盖；这里只验证注册表语义。
	s.running[1] = func() {}
	if !s.isRunning(1) {
		t.Error("已注册时 isRunning 应为 true")
	}
	// 重复启动应顶掉旧的，而不是并存。
	old := s.running[1]
	s.start(context.Background(), 1, nil)
	if s.isRunning(1) {
		t.Error("db 为 nil 时应清掉旧条目")
	}
	_ = old

	s.stop(1)
	if s.isRunning(1) {
		t.Error("停止后 isRunning 应为 false")
	}
	// 重复停止不能 panic。
	s.stop(1)
}

// TestC2Percentile 分位数计算要给边界值兜住。
func TestC2Percentile(t *testing.T) {
	if got := c2Percentile(nil, 0.9); got != 0 {
		t.Errorf("空切片应返回 0，got %d", got)
	}
	vals := []int{10, 20, 30, 40, 50}
	if got := c2Percentile(vals, 0); got != 10 {
		t.Errorf("p=0 应返回最小值，got %d", got)
	}
	if got := c2Percentile(vals, 1); got != 50 {
		t.Errorf("p=1 应返回最大值，got %d", got)
	}
	if got := c2Percentile(vals, 0.5); got != 30 {
		t.Errorf("p=0.5 应返回中位附近，got %d", got)
	}
	// 越界输入不能 panic。
	if got := c2Percentile(vals, -1); got != 10 {
		t.Errorf("p<0 应夹到 0，got %d", got)
	}
	if got := c2Percentile(vals, 5); got != 50 {
		t.Errorf("p>1 应夹到 1，got %d", got)
	}
}
