package db

import (
	"encoding/json"
	"testing"
)

// seedWebshellForOrphanTest 造一个壳，返回 id。
//
// 不指定 family_id：它由触发器 webshell_family_id() 按
// shell_type|protocol|source|key_version 算出来，手填的值会被覆盖。
func seedWebshellForOrphanTest(t *testing.T, d *DB, url string) int64 {
	t.Helper()
	var id int64
	err := d.QueryRow(`INSERT INTO webshells (name, url, shell_type, status)
		VALUES ($1,$2,'php','alive') RETURNING id`, "orphan-test", url).Scan(&id)
	if err != nil {
		t.Fatalf("造 webshell 失败: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM webshells WHERE id=$1`, id) })
	return id
}

// familyOf 读回触发器算出的 family_id。
func familyOf(t *testing.T, d *DB, wsID int64) string {
	t.Helper()
	var fam string
	if err := d.QueryRow(`SELECT family_id FROM webshells WHERE id=$1`, wsID).Scan(&fam); err != nil {
		t.Fatalf("查 family_id 失败: %v", err)
	}
	return fam
}

// seedSessionForOrphanTest 造一个绑定到壳上的活跃会话。
func seedSessionForOrphanTest(t *testing.T, d *DB, wsID int64, name string) int64 {
	t.Helper()
	var id int64
	err := d.QueryRow(`INSERT INTO intranet_sessions
		(name, webshell_id, host, cwd, status, transport, metadata)
		VALUES ($1,$2,'orphan.test','/','active','webshell','{}'::jsonb) RETURNING id`, name, wsID).Scan(&id)
	if err != nil {
		t.Fatalf("造会话失败: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intranet_sessions WHERE id=$1`, id) })
	return id
}

// TestDeleteWebshellClosesOrphanedSessions 删壳必须把关联会话标记为失效，
// 而不是让 webshell_id 变成 NULL 的僵尸。
func TestDeleteWebshellClosesOrphanedSessions(t *testing.T) {
	d := openC2TestDB(t)
	wsID := seedWebshellForOrphanTest(t, d, "http://orphan.test/shell.php")
	sid := seedSessionForOrphanTest(t, d, wsID, "orphan_session")

	ok, err := d.DeleteWebshell(wsID)
	if err != nil {
		t.Fatalf("删壳失败: %v", err)
	}
	if !ok {
		t.Fatal("删壳应返回 true")
	}

	var status, note string
	var wsRef *int64
	if err := d.QueryRow(`SELECT status, note, webshell_id FROM intranet_sessions WHERE id=$1`, sid).
		Scan(&status, &note, &wsRef); err != nil {
		t.Fatalf("查会话失败: %v", err)
	}
	if status != IntranetSessionClosed {
		t.Errorf("会话状态应为 %q（已失效），实际 %q", IntranetSessionClosed, status)
	}
	if note == "" {
		t.Error("会话 note 应记录失效原因")
	}
	// SET NULL 仍然生效（外键行为不变），但会话已经明确标成 closed，
	// 不会再出现「列表里有、exec 时才发现没壳」。
	if wsRef != nil {
		t.Errorf("webshell_id 应被外键置空，实际 %v", *wsRef)
	}

	// metadata 里要留壳的 URL 快照：壳行已经没了，不留就查不到会话当初连的是谁。
	var metaRaw string
	if err := d.QueryRow(`SELECT metadata::text FROM intranet_sessions WHERE id=$1`, sid).Scan(&metaRaw); err != nil {
		t.Fatalf("查 metadata 失败: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(metaRaw), &meta); err != nil {
		t.Fatalf("metadata 不是合法 JSON: %v", err)
	}
	if meta["orphaned_by_webshell_delete"] != true {
		t.Error("metadata 应标记 orphaned_by_webshell_delete")
	}
	if meta["orphaned_webshell_url"] != "http://orphan.test/shell.php" {
		t.Errorf("metadata 应留壳 URL 快照，实际 %v", meta["orphaned_webshell_url"])
	}
}

// TestDeleteWebshellKeepsOtherSessions 删壳只能影响绑定它的会话。
func TestDeleteWebshellKeepsOtherSessions(t *testing.T) {
	d := openC2TestDB(t)
	wsA := seedWebshellForOrphanTest(t, d, "http://orphan.test/a.php")
	wsB := seedWebshellForOrphanTest(t, d, "http://orphan.test/b.php")
	sidA := seedSessionForOrphanTest(t, d, wsA, "sess_a")
	sidB := seedSessionForOrphanTest(t, d, wsB, "sess_b")

	if _, err := d.DeleteWebshell(wsA); err != nil {
		t.Fatalf("删壳失败: %v", err)
	}

	var statusA, statusB string
	_ = d.QueryRow(`SELECT status FROM intranet_sessions WHERE id=$1`, sidA).Scan(&statusA)
	_ = d.QueryRow(`SELECT status FROM intranet_sessions WHERE id=$1`, sidB).Scan(&statusB)
	if statusA != IntranetSessionClosed {
		t.Errorf("被删壳的会话应失效，实际 %q", statusA)
	}
	if statusB != IntranetSessionActive {
		t.Errorf("无关会话不应受影响，实际 %q", statusB)
	}
}

// TestDeleteWebshellDoesNotTouchClosedSessions 已经关闭的会话不重复标记：
// 否则 note 会被同一句话堆满，也会覆盖更早的关闭原因。
func TestDeleteWebshellDoesNotTouchClosedSessions(t *testing.T) {
	d := openC2TestDB(t)
	wsID := seedWebshellForOrphanTest(t, d, "http://orphan.test/c.php")
	sid := seedSessionForOrphanTest(t, d, wsID, "sess_closed")

	if _, err := d.Exec(`UPDATE intranet_sessions SET status=$2, note='更早的关闭原因' WHERE id=$1`,
		sid, IntranetSessionClosed); err != nil {
		t.Fatalf("预设 closed 失败: %v", err)
	}

	if _, err := d.DeleteWebshell(wsID); err != nil {
		t.Fatalf("删壳失败: %v", err)
	}

	var note string
	if err := d.QueryRow(`SELECT note FROM intranet_sessions WHERE id=$1`, sid).Scan(&note); err != nil {
		t.Fatalf("查 note 失败: %v", err)
	}
	if note != "更早的关闭原因" {
		t.Errorf("已关闭会话的 note 不应被改写，实际 %q", note)
	}
}

// TestDeleteWebshellMissingReturnsFalse 删不存在的壳返回 false，不报错。
func TestDeleteWebshellMissingReturnsFalse(t *testing.T) {
	d := openC2TestDB(t)
	ok, err := d.DeleteWebshell(999999999)
	if err != nil {
		t.Fatalf("删不存在的壳不应报错: %v", err)
	}
	if ok {
		t.Error("删不存在的壳应返回 false")
	}
}

// TestDeleteWebshellsByFamilyClosesOrphanedSessions 批量删同样要处理僵尸。
func TestDeleteWebshellsByFamilyClosesOrphanedSessions(t *testing.T) {
	d := openC2TestDB(t)
	ws1 := seedWebshellForOrphanTest(t, d, "http://orphan.test/f1.php")
	ws2 := seedWebshellForOrphanTest(t, d, "http://orphan.test/f2.php")
	sid1 := seedSessionForOrphanTest(t, d, ws1, "batch_s1")
	sid2 := seedSessionForOrphanTest(t, d, ws2, "batch_s2")

	// 两个壳的 shell_type/protocol/source/key_version 相同，触发器会算出同一个族。
	fam := familyOf(t, d, ws1)
	if fam2 := familyOf(t, d, ws2); fam2 != fam {
		t.Fatalf("两个同模板壳应属同一族，实际 %q / %q", fam, fam2)
	}

	n, err := d.DeleteWebshellsByFamily(fam)
	if err != nil {
		t.Fatalf("批量删失败: %v", err)
	}
	if n != 2 {
		t.Errorf("应删 2 个壳，实际 %d", n)
	}

	for _, sid := range []int64{sid1, sid2} {
		var status string
		if err := d.QueryRow(`SELECT status FROM intranet_sessions WHERE id=$1`, sid).Scan(&status); err != nil {
			t.Fatalf("查会话失败: %v", err)
		}
		if status != IntranetSessionClosed {
			t.Errorf("会话 %d 应失效，实际 %q", sid, status)
		}
	}

	// 空族 ID 必须拒绝，不能变成「删光所有壳」。
	if _, err := d.DeleteWebshellsByFamily("  "); err == nil {
		t.Error("空族 ID 应被拒绝")
	}
}
