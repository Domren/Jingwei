package evidence

import (
	"strings"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/verdict"
)

// 准入判定的接线（C1/C2/C3）。
//
// 判定要用证明报文的响应正文，正文只在证据层（packet）拿得到，数据库里只有头
// 与 hash。所以判定发生在这里，结论作为一列随漏洞一起落库——导出时只读这一列，
// 不再重新判定，保证「同一条漏洞两次导出结论一致」。

// assessVerdict 计算三档结论与说明。
func (s *Store) assessVerdict(in db.RecordFindingInput, prepared []db.PreparedTrafficEvidence, packet rawPacket) (string, string) {
	hasProof := strings.TrimSpace(in.RawRequest) != "" && strings.TrimSpace(in.RawResponse) != ""
	if !hasProof {
		for _, p := range prepared {
			if strings.EqualFold(p.Ref.Role, "proof") {
				hasProof = true
				break
			}
		}
	}
	steps := 0
	if in.Reproduction != nil {
		steps = in.Reproduction.StepCount()
	}
	obs := verdict.FindingObservation{
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Evidence:  in.Evidence,
		// 证明报文正文：优先用本次准备出来的（role=proof 的那条），
		// 没有就用非 HTTP 协议的原始字节。
		ProofRequest:   packet.Request,
		ProofResponse:  firstNonEmpty(packet.Response, in.RawResponse),
		HasProof:       hasProof,
		ProofTruncated: packetTruncated(packet) || strings.Contains(in.RawResponse, "[报文过长，已截断]"),
		StepCount:      steps,
		Confidence:     in.Confidence,
	}
	if strings.TrimSpace(in.Protocol) != "" {
		// 非 HTTP 协议没有请求/响应头结构，正文比较按原始字节；截断判断只看标记。
		obs.ProofResponse = in.RawResponse
	}
	decision := verdict.AssessFinding(obs)
	return decision.Verdict, decision.Explain()
}

// packetTruncated 判断整理出来的报文是否被证据层的上限截断。
func packetTruncated(p rawPacket) bool {
	return len(p.Response) >= maxCapturedPacketBody || len(p.Request) >= maxCapturedPacketBody
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
