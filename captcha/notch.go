// Package captcha 之 NotchCV：新式滑块验证码（拼块=纯装饰图）的缺口定位器。
//
// 核心洞察（2026-12 实测校准）：MIIT 缺口渲染是一片「灰色空白」——视觉亲证
// 「90% 画面为均匀浅灰色纯色块」。它是**无彩色的低方差区域**，而背景是印象派
// 画作：到处是彩色笔触。用两个最简单直白的指标即可把它从画作里筛出来：
//
//   A. 低方差：窗口内灰度标准差极小（空白块近乎均匀）；
//   B. 低饱和度：窗口内 RGB 的平均饱和度极低（灰色没有颜色，画作有）。
//
// 滑窗取两者综合最小者即缺口。纯像素统计，无模板、无匹配、无融合权重玄学。
// 唯一需要防的误报是画作自身的均匀区域（天空/水面）——但那些是「有彩色的
// 均匀」（天空蓝），饱和度判据天然排除；灰白天空类背景由方差+饱和度同时
// 最低的组合约束兜住。
package captcha

import (
	"errors"
	"fmt"
	"image"
	"math"
	"sort"
)

// NotchOptions 控制缺口检测。
type NotchOptions struct {
	// PieceWidth 是滑动窗口宽度（=拼块宽）。0 = 70。
	PieceWidth int
	// MinX / MaxX 限定水平搜索范围。MinX<=0 → 30（跳过拼块占位最左区）。
	MinX, MaxX int
}

// NotchResult 是缺口定位结果。
type NotchResult struct {
	// X 是缺口左边缘在背景图内的 x 坐标（拖拽距离 = X - 拼块当前偏移，由调用方算）。
	X int `json:"x"`
	// Y 是缺口顶部 y 坐标。
	Y int `json:"y"`
	// Score 是缺口置信度（0..1，越大越确定），由方差与饱和度的绝对水平评估。
	Score float64 `json:"score"`
	// Stats 是诊断数据：窗口灰度标准差与平均饱和度。
	Stats struct {
		StdDev  float64 `json:"stddev"`  // 窗口灰度标准差（越小越「空白」）
		SatMean float64 `json:"satmean"` // 窗口平均饱和度（0..1，灰≈0）
	} `json:"stats"`
	// Candidates 前几个候选（供审计）。
	Candidates []NotchCandidate `json:"-"`
}

// NotchCandidate 一个候选位置。
type NotchCandidate struct {
	X     int     `json:"x"`
	Y     int     `json:"y"`
	Score float64 `json:"score"`
}

// SolveNotch 在背景图上定位灰色空白缺口。
func SolveNotch(background []byte, opts NotchOptions) (*NotchResult, error) {
	img, err := decodeImage(background)
	if err != nil {
		return nil, fmt.Errorf("背景图: %w", err)
	}
	return solveNotchImage(img, opts)
}

// SolveNotchFromImage 是 image.Image 版本。
func SolveNotchFromImage(img image.Image, opts NotchOptions) (*NotchResult, error) {
	return solveNotchImage(img, opts)
}

func solveNotchImage(img image.Image, opts NotchOptions) (*NotchResult, error) {
	b := img.Bounds()
	W, H := b.Dx(), b.Dy()
	if W < 100 || H < 60 {
		return nil, errors.New("背景图过小")
	}
	S := opts.PieceWidth
	if S <= 0 {
		S = 70
	}
	if S > W/2 || S > H {
		return nil, fmt.Errorf("窗口宽 %d 与背景 %dx%d 不匹配", S, W, H)
	}
	minX := opts.MinX
	if minX <= 0 {
		minX = 30
	}
	maxX := opts.MaxX
	if maxX <= 0 || maxX > W-S {
		maxX = W - S
	}
	if minX >= maxX {
		return nil, errors.New("搜索范围为空")
	}

	// 预计算灰度与饱和度平面。
	gray := make([]float64, W*H)
	sat := make([]float64, W*H) // 0..1
	for y := 0; y < H; y++ {
		for x := 0; x < W; x++ {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			fr, fg, fb := float64(r>>8), float64(g>>8), float64(bl>>8)
			gray[y*W+x] = 0.299*fr + 0.587*fg + 0.114*fb
			mx := math.Max(fr, math.Max(fg, fb))
			mn := math.Min(fr, math.Min(fg, fb))
			if mx <= 1e-6 {
				sat[y*W+x] = 0
			} else {
				sat[y*W+x] = (mx - mn) / mx // HSV 的 S
			}
		}
	}
	// 积分图（O(1) 窗口和）：gray 与 gray² 与 sat。
	isum := make([]float64, (W+1)*(H+1))
	isq := make([]float64, (W+1)*(H+1))
	issat := make([]float64, (W+1)*(H+1))
	for y := 0; y < H; y++ {
		var rs, rq, rt float64
		for x := 0; x < W; x++ {
			v := gray[y*W+x]
			rs += v
			rq += v * v
			rt += sat[y*W+x]
			isum[(y+1)*(W+1)+(x+1)] = isum[y*(W+1)+(x+1)] + rs
			isq[(y+1)*(W+1)+(x+1)] = isq[y*(W+1)+(x+1)] + rq
			issat[(y+1)*(W+1)+(x+1)] = issat[y*(W+1)+(x+1)] + rt
		}
	}
	winSum := func(x, y int) float64 {
		return isum[(y+S)*(W+1)+(x+S)] - isum[y*(W+1)+(x+S)] - isum[(y+S)*(W+1)+x] + isum[y*(W+1)+x]
	}
	winSq := func(x, y int) float64 {
		return isq[(y+S)*(W+1)+(x+S)] - isq[y*(W+1)+(x+S)] - isq[(y+S)*(W+1)+x] + isq[y*(W+1)+x]
	}
	winSat := func(x, y int) float64 {
		return issat[(y+S)*(W+1)+(x+S)] - issat[y*(W+1)+(x+S)] - issat[(y+S)*(W+1)+x] + issat[y*(W+1)+x]
	}
	n := float64(S * S)

	// 评分与模式判别：MIIT 缺口有两种渲染（2026-12 实测）：
	//   模式 A「灰色空白」：std 与 sats 双低（空白灰块）；
	//   模式 B「变暗叠影」：原画作内容保留但整体变暗/对比度骤降——std 低
	//   （画面被压平）但 sats 可能仍高；此时窗口与其外环的亮度差大。
	// 两种模式都以「窗口内部均匀（std 低）」为共同前提；差异只在饱和度与
	// 亮度关系上。综合分 = std + 环差兜底（模式 B 的信号）。
	type cand2 struct {
		x, y      int
		std, sats float64
		ring      float64 // 窗口均值与外环均值之差（模式 B 信号）
	}
	var all []cand2
	for y := 0; y+S+6 <= H; y++ {
		for x := minX; x <= maxX; x++ {
			mean := winSum(x, y) / n
			varr := winSq(x, y)/n - mean*mean
			if varr < 0 {
				varr = 0
			}
			std := math.Sqrt(varr)
			sats := winSat(x, y) / n
			// 外环（12px 厚）均值：仅取上下左右四条带的平均（近似）。
			var ringSum float64
			var ringN float64
			R2 := 12
			// 上带。
			for dy := 0; dy < R2; dy++ {
				for dx := 0; dx < S+2*R2; dx++ {
					yy := y - R2 + dy
					xx := x - R2 + dx
					if yy < 0 || xx < 0 || xx >= W {
						continue
					}
					ringSum += gray[yy*W+xx]
					ringN++
				}
			}
			// 下带。
			for dy := 0; dy < R2; dy++ {
				for dx := 0; dx < S+2*R2; dx++ {
					yy := y + S + dy
					xx := x - R2 + dx
					if yy >= H || xx < 0 || xx >= W {
						continue
					}
					ringSum += gray[yy*W+xx]
					ringN++
				}
			}
			// 左带。
			for dx := 0; dx < R2; dx++ {
				for dy := 0; dy < S; dy++ {
					yy := y + dy
					xx := x - R2 + dx
					if yy < 0 || xx < 0 || xx >= W {
						continue
					}
					ringSum += gray[yy*W+xx]
					ringN++
				}
			}
			// 右带。
			for dx := 0; dx < R2; dx++ {
				for dy := 0; dy < S; dy++ {
					yy := y + dy
					xx := x + S + dx
					if yy >= H || xx >= W {
						continue
					}
					ringSum += gray[yy*W+xx]
					ringN++
				}
			}
			ring := 0.0
			if ringN > 0 {
				ring = mean - ringSum/ringN
				if ring < 0 {
					ring = -ring
				}
			}
			all = append(all, cand2{x: x, y: y, std: std, sats: sats, ring: ring})
		}
	}
	if len(all) == 0 {
		return nil, errors.New("无候选位置")
	}

	// 综合分（越小越好）：
	//   std 低 = 窗口内部均匀（两模式共同前提，权重最高）；
	//   50*sats 低 = 模式 A「灰色」奖励；
	//   0.4*ring 高 = 模式 B「与周围亮度突变」奖励（取负号变低）。
	// raw 样本标定：真值 246 处 sat≈0.48（模式 B）、ring 显著；误报点
	//（画作均匀区）ring 小。diag 样本：真值 275 处 std/sat 双低。
	score := func(c cand2) float64 {
		return c.std + 50*c.sats - 0.4*c.ring
	}
	sort.Slice(all, func(i, j int) bool { return score(all[i]) < score(all[j]) })

	best := all[0]
	// 置信度：模式 A（灰白）看 std/sat 双低；模式 B 看 ring 大。取二者较优。
	confA := math.Max(0, math.Min(1, (8-best.std)/8)) * math.Max(0, math.Min(1, (0.12-best.sats)/0.12))
	confB := math.Max(0, math.Min(1, (best.ring-15)/40))
	conf := math.Max(confA, confB)
	out := &NotchResult{X: best.x, Y: best.y, Score: math.Round(conf*1000) / 1000}
	out.Stats.StdDev = math.Round(best.std*100) / 100
	out.Stats.SatMean = math.Round(best.sats*1000) / 1000
	const topN = 5
	for i := 0; i < topN && i < len(all); i++ {
		c := all[i]
		out.Candidates = append(out.Candidates, NotchCandidate{X: c.x, Y: c.y, Score: math.Round(score(c)*100) / 100})
	}
	return out, nil
}
