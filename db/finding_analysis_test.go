package db

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

// D2：分析补充入库时固化一次；重写取最新；导出侧只读这一份。
func TestFindingAnalysisWrittenOnceThenRead(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("finding analysis", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	defer func() { purgeTaskNow(t, d, task.ID, ids...) }()

	repro := &Reproduction{
		Steps: []ReproStep{{
			Request:  "GET /a?id=1' HTTP/1.1\r\nHost: x.com\r\n\r\n",
			Response: "HTTP/1.1 500 Internal Server Error\r\n\r\nSQL syntax error",
			Proves:   "参数 id 拼接进 SQL",
		}},
		Rationale: RationaleBlock{
			WhyTarget: "公网可达且登录后可访问",
			WhyParam:  "id 参与 SQL 拼接",
			Impact:    "可读出用户表全部手机号",
			Bypass:    []string{"双写绕过 WAF"},
		},
	}
	var fid int64
	if err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		out, e := RecordFindingTx(context.Background(), tx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID,
			VulnClass: "sqli", Name: "搜索参数注入", Severity: "high",
			Summary: "参数 id 可注入", Evidence: "回显 SQL 报错", Worker: "work#1",
			Reproduction: repro,
		}, nil)
		if out != nil {
			fid = out.FindingID
		}
		return e
	}); err != nil {
		t.Fatal(err)
	}
	ids = append(ids, fid)

	got, err := d.GetFindingAnalysis(context.Background(), fid)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"影响：可读出用户表全部手机号", "为什么是这个参数：id 参与 SQL 拼接", "绕过说明：双写绕过 WAF"} {
		if !strings.Contains(got, want) {
			t.Fatalf("analysis missing %q: %s", want, got)
		}
	}
	// 只有一条记录：入库即 upsert，不是每次追加一份。
	var rows int
	if err := d.QueryRow(`SELECT COUNT(*) FROM finding_analysis WHERE finding_id=$1`, fid).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("finding_analysis rows = %d, want 1", rows)
	}

	// 重写一次：取最新，不累加。
	if err := d.SetFindingAnalysis(context.Background(), fid, "人工复核：影响范围限于当前租户。", "human", "", ""); err != nil {
		t.Fatal(err)
	}
	m, err := d.FindAnalyses([]int64{fid})
	if err != nil {
		t.Fatal(err)
	}
	if m[fid] != "人工复核：影响范围限于当前租户。" {
		t.Fatalf("FindAnalyses = %q, want latest", m[fid])
	}

	// 导出侧只读：读一次不得改动 updated_at。
	var before, after string
	if err := d.QueryRow(`SELECT updated_at::text FROM finding_analysis WHERE finding_id=$1`, fid).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := d.FindAnalyses([]int64{fid}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT updated_at::text FROM finding_analysis WHERE finding_id=$1`, fid).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("读取改了 updated_at（%s → %s），导出必须只读", before, after)
	}
}

// 没有 rationale 就不写分析：空白比一段编造的影响描述更诚实。
func TestFindingAnalysisSkippedWithoutRationale(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("finding analysis empty", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	defer func() { purgeTaskNow(t, d, task.ID, ids...) }()

	var fid int64
	if err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		out, e := RecordFindingTx(context.Background(), tx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID,
			VulnClass: "xss", Name: "反射型跨站", Severity: "medium",
			Summary: "回显未转义", Evidence: "回显 <script>", Worker: "work#1",
		}, nil)
		if out != nil {
			fid = out.FindingID
		}
		return e
	}); err != nil {
		t.Fatal(err)
	}
	ids = append(ids, fid)
	got, err := d.GetFindingAnalysis(context.Background(), fid)
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("analysis should be empty, got %q", got)
	}
}
