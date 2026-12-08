package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/Domren/jingwei/db"
)

// 缺 proof 的补救路径（B2 / C3）。
//
// 旧行为是直接拒收，模型随后要么放弃这条漏洞，要么拿别的请求凑一条——两种结果
// 都比「先找一遍」差。这里按资产地址把本次任务窗口内的请求捞出来：
//   - 唯一精确匹配（方法 + 路径都对）→ 自动绑为 proof，并在 note 里写明是平台
//     反查的结果（人工仍要复核）；
//   - 多个候选 → 把候选列给模型，让它用 traffic_get / 缓冲 id 核实后显式绑定；
//   - 没有候选 → 才回到原来的拒收文案，并说明找过了。
//
// 自动绑定只在「唯一精确匹配」时发生：多个候选说明存在歧义，替模型挑一条等于
// 替它编证据。

// findingCandidates 反查候选。返回候选与一句人类可读的查找说明（用于错误文案）。
func (t *ToolSet) findingCandidates(ctx context.Context, repro *db.Reproduction) ([]db.EvidenceCandidate, string) {
	finder, ok := t.findingRecorder.(EvidenceFinder)
	if !ok || finder == nil {
		return nil, "证据库不可用，无法反查"
	}
	assetURL, method := candidateTarget(repro)
	if assetURL == "" {
		return nil, "复现步骤里没有可解析的 URL"
	}
	q := db.EvidenceCandidateQuery{TaskID: t.taskID, AssetURL: assetURL, Method: method, Limit: 8}
	if t.ts != nil {
		if pg := t.ts.DB(); pg != nil {
			q.Since = pg.TaskWindowStart(t.taskID)
		}
	}
	cands, err := finder.Candidates(ctx, q)
	if err != nil {
		return nil, "反查失败：" + err.Error()
	}
	if len(cands) == 0 {
		return nil, fmt.Sprintf("已按 %s %s 在本次任务窗口内查找，无候选", strings.ToUpper(method), assetURL)
	}
	return cands, fmt.Sprintf("已按 %s %s 在本次任务窗口内找到 %d 条候选", strings.ToUpper(method), assetURL, len(cands))
}

// candidateTarget 从复现过程里取「主端点 + 方法」：POC 优先，其次第一步的请求行。
func candidateTarget(repro *db.Reproduction) (assetURL, method string) {
	if repro == nil {
		return "", ""
	}
	if repro.Poc.URL != "" {
		assetURL = db.NormalizeAssetURL(repro.Poc.URL)
		method = strings.ToUpper(strings.TrimSpace(repro.Poc.Method))
	}
	if assetURL == "" {
		assetURL = db.NormalizeAssetURL(repro.EntryPoint)
		if method == "" {
			if fields := strings.Fields(repro.EntryPoint); len(fields) >= 2 && isHTTPMethod(fields[0]) {
				method = strings.ToUpper(fields[0])
			}
		}
	}
	if assetURL == "" {
		for _, st := range repro.Steps {
			line := reproFirstLine(st.Request)
			if line == "" {
				continue
			}
			if assetURL = db.NormalizeAssetURL(line); assetURL != "" {
				if fields := strings.Fields(line); len(fields) > 0 {
					method = strings.ToUpper(fields[0])
				}
				break
			}
		}
	}
	if method == "" {
		method = "GET"
	}
	return assetURL, method
}

func isHTTPMethod(s string) bool {
	switch strings.ToUpper(s) {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func reproFirstLine(s string) string {
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

// autoBindCandidate 只在唯一精确匹配时返回它的 ID。
func autoBindCandidate(cands []db.EvidenceCandidate) string {
	var exact []string
	for _, c := range cands {
		if c.Match == "exact" {
			exact = append(exact, c.ID)
		}
	}
	if len(exact) == 1 {
		return exact[0]
	}
	return ""
}

// candidatePrompt 把候选渲染成模型能直接照做的指令（含每个 ID 的用途说明）。
func candidatePrompt(cands []db.EvidenceCandidate) string {
	var b strings.Builder
	b.WriteString("HTTP 漏洞缺少证明报文，但平台在本次任务窗口内找到了下列候选请求。请先用 traffic_get（buf: 前缀的用 traffic_blob 不可用，改为直接引用）核实哪一条真正支持该结论，")
	b.WriteString("再带着 traffic_refs 重新调用 report_finding（role=proof）。**不要**仅凭 URL 相同就绑定：响应必须能证明漏洞。\n")
	for _, c := range cands {
		fmt.Fprintf(&b, "- %s  %s %s  状态=%d  长度=%dB  吻合=%s  来源=%s\n", c.ID, c.Method, c.URL, c.Status, c.RespLen, c.Match, c.Source)
	}
	b.WriteString("绑定格式：traffic_refs=[{traffic_id:\"<上面的 ID>\", role:\"proof\", note:\"这条响应如何证明漏洞\"}]。")
	b.WriteString("其实一条都不支持时，改传 no_raw_capture=true 并在 evidence 写明原因。本次调用未登记漏洞，不会产生重复记录。")
	return b.String()
}
