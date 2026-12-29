// Package clock 是全进程的统一时间源。
//
// 为什么需要它：任务日志（scan_tasks.log / deep_tasks.log）过去写入的是
// 裸文本（"[discover] 端口扫描进度 1000/65535"），没有任何时间戳，事后翻日志
// 只能靠容器标准输出里的行序猜时间；前端各处又各用各的 new Date()，浏览器时钟
// 一偏，页面显示的时间就跟服务端对不上。这里把「现在几点」收敛成唯一入口，
// 所有落库、打印、展示的时间都从这里取，格式也只认这里的常量。
//
// 校准基准：本机系统时钟。按需求不做外部时间源（不联网、不依赖 NTP），
// 所以 offset 恒为 0——但校准流程仍然真实执行并留痕：启动时校准一次，之后每
// 三个小时一次，每次记录系统时间与上次校准的漂移。将来若要接外部时间源，
// 只需在 calibrateOnce 里把基准换掉，调用方一行都不用改。
package clock

import (
	"log"
	"sync"
	"time"
)

// 时间格式常量。所有需要展示或落库的时间都应使用这些，不要各写各的 layout。
const (
	// LayoutTime 是 24 小时制时分秒，用于版本号旁的时间与任务日志行首。
	LayoutTime = "15:04:05"
	// LayoutCivil 是公历带秒，与「请求重发」页的时钟同格式。
	LayoutCivil = "2006年01月02日 15:04:05"
	// LayoutStamp 用于文件名等需要紧凑排序的场合。
	LayoutStamp = "20060102-150405"
	// LayoutFull 用于需要完整日期时间的展示。
	LayoutFull = "2006-01-02 15:04:05"
)

// RecalibrateInterval 是自动校准周期。启动时会立即校准一次，之后按此间隔重复。
const RecalibrateInterval = 3 * time.Hour

// state 保存当前校准结果。offset 是「真实时间 - 本机系统时间」，基准为本机
// 系统时钟时恒为 0；保留这个字段是为了让将来换外部时间源时调用方无需改动。
type state struct {
	mu           sync.RWMutex
	offset       time.Duration
	calibratedAt time.Time
	calibrations int64
	lastDrift    time.Duration
}

var st state

// Now 返回当前统一时间。所有需要「现在几点」的地方都应调用它，而不是 time.Now()。
func Now() time.Time {
	st.mu.RLock()
	off := st.offset
	st.mu.RUnlock()
	return time.Now().Add(off)
}

// Offset 返回当前校准偏移量（基准为本机系统时钟时恒为 0）。
func Offset() time.Duration {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.offset
}

// Stats 返回校准统计，供 /api/health 与启动日志展示。
func Stats() (calibrations int64, calibratedAt time.Time, offset, lastDrift time.Duration) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.calibrations, st.calibratedAt, st.offset, st.lastDrift
}

// Format 按给定 layout 格式化当前统一时间。
func Format(layout string) string { return Now().Format(layout) }

// TimeString 返回 24 小时制时分秒，例：14:42:09。
func TimeString() string { return Now().Format(LayoutTime) }

// CivilString 返回公历带秒，例：2026年12月28日 14:42:09。
func CivilString() string { return Now().Format(LayoutCivil) }

// Stamp 返回紧凑时间戳，例：20261228-144209。
func Stamp() string { return Now().Format(LayoutStamp) }

// StampLine 给一行日志加上统一时间前缀，例："14:42:09 [discover] 开始资产发现"。
// 已经带过时间前缀的行不会重复加——重入安全，避免同一条日志被二次加工。
func StampLine(line string) string {
	if HasStamp(line) {
		return line
	}
	return TimeString() + " " + line
}

// HasStamp 判断一行是否已经带上了本包的时间前缀。
func HasStamp(line string) bool {
	// 必须留出第 9 个字节给分隔空格：恰好 8 字节的 "12:34:56" 不算已加戳，
	// 否则下面 line[8] 会越界。
	if len(line) < len(LayoutTime)+1 {
		return false
	}
	// 形如 "15:04:05 " —— 前 8 字节必须是 HH:MM:SS，其后跟一个空格。
	for i := 0; i < 8; i++ {
		c := line[i]
		switch i {
		case 2, 5:
			if c != ':' {
				return false
			}
		default:
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return line[8] == ' '
}

// calibrateOnce 执行一次校准。基准是本机系统时钟，因此 offset 归零；
// 仍要真实走一遍并留痕，这样「每次启动 + 每三小时校准一次」是可验证的，
// 而不是一段没人调用的死代码。
func calibrateOnce() {
	sysNow := time.Now()

	st.mu.Lock()
	prev := st.calibratedAt
	st.offset = 0
	st.calibratedAt = sysNow
	st.calibrations++
	count := st.calibrations
	st.mu.Unlock()

	if count == 1 {
		log.Printf("[clock] 时间源已校准：本机系统时钟 %s（基准=本机系统时钟，偏移 0）",
			sysNow.Format(LayoutFull))
		return
	}
	// 上次校准到现在，系统时钟自己走了多久 vs 墙钟走了多久。
	// 两者差值即这段时间内的时钟漂移，纯记录，不做修正。
	elapsed := sysNow.Sub(prev)
	st.mu.Lock()
	st.lastDrift = elapsed - RecalibrateInterval
	drift := st.lastDrift
	st.mu.Unlock()
	log.Printf("[clock] 第 %d 次校准：本机系统时钟 %s，距上次 %s，周期偏差 %s",
		count, sysNow.Format(LayoutFull), elapsed.Round(time.Second), drift.Round(time.Second))
}

// Calibrate 立即校准一次，并启动后台自动校准（启动 + 每 RecalibrateInterval）。
// stop 关闭时后台协程退出；传 nil 表示随进程一直跑。
func Calibrate(stop <-chan struct{}) {
	calibrateOnce()
	go func() {
		ticker := time.NewTicker(RecalibrateInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				calibrateOnce()
			case <-stop:
				return
			}
		}
	}()
}
