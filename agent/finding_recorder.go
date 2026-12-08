package agent

import (
	"context"

	"github.com/Domren/jingwei/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// FindingShotter is the optional capability of a recorder: render the forensic
// panel of a recorded finding into an evidence screenshot. Hosts that can
// render (the evidence store can) implement it; the agent treats it as a
// best-effort extra and never blocks a confirmed finding on it.
type FindingShotter interface {
	CaptureShot(context.Context, int64) (int64, error)
}

// EvidenceFinder 是记录器的可选能力：按资产地址反查候选请求（B2）。
//
// 为什么挂在记录器上而不是新开一路依赖：记录器本来就握着流量索引与任务窗口，
// 它是最清楚「这条请求能不能当证据」的组件。实现方是 evidence.Store。
type EvidenceFinder interface {
	Candidates(context.Context, db.EvidenceCandidateQuery) ([]db.EvidenceCandidate, error)
}

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
