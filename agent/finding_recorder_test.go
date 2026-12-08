package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("fixture persistence failed")
}

// report_finding rejects calls without a structured reproduction, so every
// fixture body carries this minimal one.
const reproFixture = `"reproduction":{"entry_point":"GET /fixture","steps":[{"request":"GET /fixture HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\nfixture","expected":"fixture endpoint answers","proves":"the fixture reproduces the finding"}]}`

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskFixture(t, d, task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for _, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TCP","severity":"low","summary":"verified TCP fixture","evidence":"command output proves the finding",`+reproFixture+refs+`}`), nil)
		if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("optional traffic rejected: %v %s", err, res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		f, err := d.GetFinding(out.FindingID)
		if err != nil || f == nil || len(out.Traffic.Bindings) != 0 || f.Evidence != "command output proves the finding" {
			t.Fatalf("lost non-HTTP evidence: %+v %v", f, err)
		}
	}
	if notices != 3 {
		t.Fatalf("successful reports notified %d times", notices)
	}
}

func TestReportFindingAtomicContract(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskFixture(t, d, task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","severity":"low","evidence":"fixture request answered 200 and returned the marker","traffic_refs":[{"traffic_id":"x"}],` + reproFixture + `}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	// An HTTP finding with no captured request cannot be replayed, so it is refused
	// while the reporter is still untouched; no_raw_capture is the honest way out.
	if got := call(`{"vulnclass":"TEST","summary":"no packets","severity":"low","evidence":"fixture request answered 200 and returned the marker",` + reproFixture + `}`); !strings.Contains(got, "逐字节重放") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("refused finding without packets was still recorded/notified")
	}
	got := call(`{"vulnclass":"TEST","summary":"legacy report","severity":"low","evidence":"fixture conclusion from command output","no_raw_capture":true,` + reproFixture + `}`)
	lines := strings.SplitN(got, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(got)
	}
	var out db.RecordedFinding
	if err = json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatal(err)
	}
	if lines[0] != fmt.Sprintf("finding recorded: %d", out.NodeID) || out.FindingID <= 0 || notices != 1 {
		t.Fatal(got)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != out.NodeID {
		t.Fatalf("wrong finding/node mapping: %+v %v", f, err)
	}
	// The report heading reads name first: an unnamed finding titles itself with its
	// class rather than rendering an empty section.
	if f.Name != "TEST" {
		t.Fatalf("name fallback = %q, want the vulnclass", f.Name)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","severity":"low","evidence":"fixture request answered 200 and returned the marker","traffic_refs":[{"traffic_id":"x"}],` + reproFixture + `}`); !strings.Contains(got, "未登记") {
		t.Fatal(got)
	}
	if notices != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}

func TestReportFindingParamSourcesRequired(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("param sources", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskFixture(t, d, task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))

	// 带 query 参数的步骤 + param_sources 缺失 → 拒绝并要求补（R16 复跑缺口：
	// 此前 NormalizeParamSources 对缺失静默放行，复跑 12/12 全空）。
	missing := `{"vulnclass":"SQL Injection","severity":"high","summary":"fixture sqli","evidence":"response proves the injection","reproduction":{"entry_point":"GET /product.php","steps":[{"request":"GET /product.php?id=1 HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n","response":"HTTP/1.1 200 OK","expected":"union rows","proves":"sqli"}]}}`
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(missing), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "param_sources") {
		t.Fatalf("带参数步骤缺 param_sources 应被拒绝并提示，实际：%s", res.Flatten())
	}

	// 显式登记 param_sources（query 来源）→ 通过。
	provided := `{"vulnclass":"SQL Injection","severity":"high","summary":"fixture sqli","evidence":"response proves the injection","reproduction":{"entry_point":"GET /product.php","steps":[{"request":"GET /product.php?id=1 HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n","response":"HTTP/1.1 200 OK","expected":"union rows","proves":"sqli"}],"param_sources":[{"name":"id","value":"1 UNION SELECT","source":"query","url":"http://192.0.2.10/product.php"}],"rationale":{"why_target":"公网可达的商品页","why_param":"id 直接进查询","impact":"可读取全库商品与订单"}}}`
	res, err = ts.addFinding().Call(t.Context(), json.RawMessage(provided), nil)
	if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
		t.Fatalf("显式登记 param_sources 后应通过：%v %s", err, res.Flatten())
	}

	// 无参数步骤（无 query 无 body）不受影响：不带 param_sources 也放行。
	plain := `{"vulnclass":"Information Disclosure","severity":"low","summary":"fixture info","evidence":"response proves the env file is fully readable","reproduction":{"entry_point":"GET /.env","steps":[{"request":"GET /.env HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n","response":"HTTP/1.1 200 OK","expected":"env dumped","proves":"disclosure"}],"rationale":{"why_target":"公网站点根目录","why_endpoint":"默认部署会带上 .env","impact":"泄露数据库口令"}}}`
	res, err = ts.addFinding().Call(t.Context(), json.RawMessage(plain), nil)
	if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
		t.Fatalf("无参数步骤不应被 param_sources 校验拦截：%v %s", err, res.Flatten())
	}
}
