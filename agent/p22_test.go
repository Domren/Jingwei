package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Domren/jingwei/evidence"
)

// P22 写入侧：report_finding 必须拒绝 curl 命令与简略请求，只接受完整 HTTP 报文。
func TestReportFindingRejectsIncompleteRequestPOC(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("P22 request integrity", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTaskFixture(t, d, task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))

	call := func(request string) string {
		t.Helper()
		body := `{"vulnclass":"TEST","severity":"low","summary":"p22 fixture",` +
			`"evidence":"response proves the marker",` +
			`"reproduction":{"entry_point":"GET /fixture","steps":[{"request":` +
			mustJSONString(t, request) + `,"response":"HTTP/1.1 200 OK\r\n\r\nfixture","expected":"x","proves":"y"}]}}`
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}

	for _, bad := range []string{
		"curl -i 'http://192.0.2.10/fixture'",
		"GET /fixture HTTP/1.1",              // 只有请求行
		"GET /fixture HTTP/1.1\r\nHost: x",  // 无头体分界
	} {
		got := call(bad)
		if !strings.Contains(got, "不是完整 HTTP 请求报文") {
			t.Fatalf("incomplete request should be rejected, got: %s", got)
		}
	}

	good := "GET /fixture HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n"
	got := call(good)
	if !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("complete request should be accepted, got: %s", got)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
