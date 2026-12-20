package db

import "testing"

// CVE PoC 采集队列（2026-12-20）。
//
// 采集器此前按固定优先级反复取同一批 poc_status='none' 的 CVE：处理完又标回 none，
// 89,467 个目标里始终只有前几个被查，后面的永远轮不到。OnlyStale 用 30 天冷却 +
// 最久未检查优先来推进队列，这里覆盖这几个不变量。

func cvePoCTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestListCVEIntelOnlyStale(t *testing.T) {
	d := cvePoCTestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM cve_intel WHERE cve_id LIKE '2099-%'`) })

	ids := []string{"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}
	for i, id := range ids {
		it := CVEIntel{CVEID: id, Severity: "HIGH", IsTarget: true, Priority: 100 - i, PoCStatus: "none"}
		if _, err := d.UpsertCVEIntel(&it); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE cve_intel SET poc_status='none' WHERE cve_id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	// 一条从未检查、一条刚检查过、一条 31 天前检查过
	if _, err := d.Exec(`UPDATE cve_intel SET last_checked_at = now() WHERE cve_id = $1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE cve_intel SET last_checked_at = now() - interval '31 days' WHERE cve_id = $1`, ids[2]); err != nil {
		t.Fatal(err)
	}

	stale, _, err := d.ListCVEIntel(CVEIntelFilter{Query: "2099-", OnlyTarget: true, OnlyStale: true, Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, it := range stale {
		got[it.CVEID] = true
	}
	if !got[ids[0]] {
		t.Fatalf("从未检查的应入选：%+v", got)
	}
	if got[ids[1]] {
		t.Fatalf("刚检查过的应在 30 天冷却期内排除：%+v", got)
	}
	if !got[ids[2]] {
		t.Fatalf("超过 30 天的应可重新入选：%+v", got)
	}
	// 排序：NULLS FIRST，然后 last_checked_at 升序（最久没查的排前面）。
	// 库里可能有别的测试残留，只校验我们这三条之间的相对顺序。
	positions := map[string]int{}
	for i, x := range stale {
		positions[x.CVEID] = i
	}
	if positions[ids[0]] >= positions[ids[2]] {
		t.Fatalf("从未检查的应排在 31 天前的之前，得到 %v", stale)
	}

	// 纯 OnlyMissing（列表展示）不过滤冷却，三条都该返回
	all, _, err := d.ListCVEIntel(CVEIntelFilter{Query: "2099-", OnlyMissing: true, Size: 200})
	if err != nil {
		t.Fatal(err)
	}
	allSet := map[string]bool{}
	for _, x := range all {
		allSet[x.CVEID] = true
	}
	for _, id := range ids {
		if !allSet[id] {
			t.Fatalf("OnlyMissing 应包含 %s，得到 %v", id, allSet)
		}
	}
}

func TestListCVEIntelOnlyStaleIgnoresNonNone(t *testing.T) {
	d := cvePoCTestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM cve_intel WHERE cve_id LIKE '2099-%'`) })
	it := CVEIntel{CVEID: "CVE-2099-0004", Severity: "HIGH", IsTarget: true, Priority: 100, PoCStatus: "imported"}
	if _, err := d.UpsertCVEIntel(&it); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE cve_intel SET poc_status='imported' WHERE cve_id=$1`, it.CVEID); err != nil {
		t.Fatal(err)
	}
	stale, _, err := d.ListCVEIntel(CVEIntelFilter{Query: "2099-", OnlyStale: true, Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range stale {
		if x.CVEID == it.CVEID {
			t.Fatal("已 imported 的 CVE 不应再进采集队列")
		}
	}
}

// 搜索失败只 touch 检查时间：不改 poc_status，但仍推进队列（30 天冷却后自动重试）。
func TestMarkCVEPoCChecked(t *testing.T) {
	d := cvePoCTestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM cve_intel WHERE cve_id LIKE '2099-%'`) })
	id := "CVE-2099-0005"
	it := CVEIntel{CVEID: id, Severity: "HIGH", IsTarget: true, Priority: 100, PoCStatus: "none"}
	if _, err := d.UpsertCVEIntel(&it); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE cve_intel SET poc_status='none', last_checked_at=NULL WHERE cve_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := d.MarkCVEPoCChecked(id); err != nil {
		t.Fatal(err)
	}
	stale, _, err := d.ListCVEIntel(CVEIntelFilter{Query: "2099-", OnlyStale: true, Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range stale {
		if x.CVEID == id {
			t.Fatal("刚检查过的 CVE 应被 30 天冷却排除，否则队列会卡死")
		}
	}
	// 状态不能被改成「确认没有 PoC」以外的东西：这里原本就是 none，应保持 none。
	all, _, err := d.ListCVEIntel(CVEIntelFilter{Query: "2099-", OnlyMissing: true, Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range all {
		if x.CVEID == id {
			found = true
			if x.PoCStatus != "none" {
				t.Fatalf("poc_status 不应被 touch 改动，得到 %q", x.PoCStatus)
			}
		}
	}
	if !found {
		t.Fatal("touch 后条目应仍在库里")
	}
}
