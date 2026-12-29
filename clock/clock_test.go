package clock

import (
	"strings"
	"testing"
	"time"
)

// Now 必须落在调用前后的系统时间之间——它不能凭空偏到别处去。
func TestNowTracksSystemClock(t *testing.T) {
	before := time.Now()
	got := Now()
	after := time.Now()
	if got.Before(before.Add(-time.Second)) || got.After(after.Add(time.Second)) {
		t.Fatalf("Now()=%s 落在 [%s, %s] 之外", got, before, after)
	}
}

// 基准是本机系统时钟，偏移必须恒为 0。
func TestOffsetIsZero(t *testing.T) {
	if off := Offset(); off != 0 {
		t.Fatalf("偏移应为 0（基准=本机系统时钟），得到 %s", off)
	}
}

// TimeString 是 24 小时制时分秒，形如 14:42:09。
func TestTimeStringFormat(t *testing.T) {
	s := TimeString()
	if len(s) != 8 {
		t.Fatalf("时分秒应为 8 字符 HH:MM:SS，得到 %q（%d 字符）", s, len(s))
	}
	if !HasStamp(s + " x") {
		t.Fatalf("TimeString()=%q 应被 HasStamp 识别", s)
	}
	// 24 小时制：小时位必须能到 13~23，不能是 12 小时制。
	parsed, err := time.Parse(LayoutTime, s)
	if err != nil {
		t.Fatalf("TimeString()=%q 无法按 %q 解析: %v", s, LayoutTime, err)
	}
	if parsed.Hour() < 0 || parsed.Hour() > 23 {
		t.Fatalf("小时位越界: %d", parsed.Hour())
	}
}

// CivilString 与「请求重发」页时钟同格式：2026年12月28日 14:42:09。
func TestCivilStringFormat(t *testing.T) {
	s := CivilString()
	if !strings.Contains(s, "年") || !strings.Contains(s, "月") || !strings.Contains(s, "日") {
		t.Fatalf("公历格式应含年月日，得到 %q", s)
	}
	if _, err := time.Parse(LayoutCivil, s); err != nil {
		t.Fatalf("CivilString()=%q 无法按 %q 解析: %v", s, LayoutCivil, err)
	}
}

// StampLine 给裸日志行加统一时间前缀。
func TestStampLineAddsPrefix(t *testing.T) {
	got := StampLine("[discover] 开始资产发现")
	if !HasStamp(got) {
		t.Fatalf("加戳后应带时间前缀，得到 %q", got)
	}
	if !strings.HasSuffix(got, "[discover] 开始资产发现") {
		t.Fatalf("原内容应保留在末尾，得到 %q", got)
	}
}

// 幂等：已经带戳的行不能再加一次，否则日志会出现两个时间。
func TestStampLineIdempotent(t *testing.T) {
	once := StampLine("[discover] 进度 1000/65535")
	twice := StampLine(once)
	if once != twice {
		t.Fatalf("重复加戳应幂等:\n一次=%q\n两次=%q", once, twice)
	}
	// 确认只有一个时间戳：去掉首个前缀后不应再带戳。
	if HasStamp(strings.TrimPrefix(twice, twice[:9])) {
		t.Fatalf("行首之后不应还有时间戳: %q", twice)
	}
}

// HasStamp 不能把普通日志行误判成已加戳。
func TestHasStampRejectsNonStamps(t *testing.T) {
	cases := []string{
		"",
		"[discover] 端口扫描进度 1000/65535",
		"端口扫描进度 12:34:56 之后", // 时间不在行首
		"12:34:5 x",          // 位数不对
		"12-34-56 x",         // 分隔符不对
		"ab:cd:ef x",         // 非数字
		"12:34:56",           // 后面没有空格
	}
	for _, c := range cases {
		if HasStamp(c) {
			t.Fatalf("不应识别为已加戳: %q", c)
		}
	}
}

// HasStamp 必须识别合法前缀（时间后必须跟空格分隔符）。
func TestHasStampAcceptsValid(t *testing.T) {
	for _, c := range []string{"00:00:00 x", "09:05:01 [deep]", "23:59:59 "} {
		if !HasStamp(c) {
			t.Fatalf("应识别为已加戳: %q", c)
		}
	}
}

// 恰好 8 字节的时间串没有分隔空格，不算已加戳——且不能越界 panic。
func TestHasStampExactlyEightBytes(t *testing.T) {
	if HasStamp("23:59:59") {
		t.Fatal("没有分隔空格的 8 字节时间串不应算已加戳")
	}
}

// 启动校准必须真的执行并计数。
func TestCalibrateRunsOnceAtStartup(t *testing.T) {
	_, _, _, _ = Stats()
	before, _, _, _ := Stats()
	stop := make(chan struct{})
	Calibrate(stop)
	defer close(stop)

	after, at, off, _ := Stats()
	if after <= before {
		t.Fatalf("启动校准应使计数增加: before=%d after=%d", before, after)
	}
	if at.IsZero() {
		t.Fatal("校准时间不应为零值")
	}
	if off != 0 {
		t.Fatalf("基准为本机系统时钟时偏移应为 0，得到 %s", off)
	}
}

// 自动校准周期必须是三小时。
func TestRecalibrateIntervalIsThreeHours(t *testing.T) {
	if RecalibrateInterval != 3*time.Hour {
		t.Fatalf("校准周期应为 3 小时，得到 %s", RecalibrateInterval)
	}
}

// stop 关闭后后台协程必须退出，不能泄漏。
func TestCalibrateStopsOnClose(t *testing.T) {
	stop := make(chan struct{})
	Calibrate(stop)
	close(stop)
	// 给协程一点时间观察到关闭；随后计数不应再增长。
	time.Sleep(50 * time.Millisecond)
	n1, _, _, _ := Stats()
	time.Sleep(100 * time.Millisecond)
	n2, _, _, _ := Stats()
	if n1 != n2 {
		t.Fatalf("stop 关闭后不应继续校准: %d -> %d", n1, n2)
	}
}
