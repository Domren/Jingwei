package scanner

import (
	_ "embed"
	"strings"
)

// Tier-1 子域名字典：SecLists subdomains-top1million-110000 的前 1000 高频词，
// 经清洗（去纯数字/超短/非法字符/去重）后 959 条（2026-12-17）。
// 用 go:embed 内置进单二进制，不引入运行时文件依赖。
//
// 为什么是前 1000 而不是全量 11 万：
//
//	枚举有 MaxQueries=20000 的预算闸门；单根域名 × 全量词会瞬间耗尽预算，
//	绝大多数字典尾部低频词根本跑不到，还把「截断」伪装成「测完了」。
//	前 1000 是频率最高的高信号集，能在预算内快速跑完；要全量爆破由操作员
//	通过 UI 自定义字典导入并在独立子域名任务里提高预算。
//
//go:embed subdata/tier1.txt
var tier1WordlistRaw string

// SubdomainWordlist 是默认内置字典（embed 的 Tier-1 959 词）。
var SubdomainWordlist = loadTier1Wordlist()

func loadTier1Wordlist() []string {
	lines := strings.Split(tier1WordlistRaw, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if w := strings.TrimSpace(l); w != "" {
			out = append(out, w)
		}
	}
	return out
}
