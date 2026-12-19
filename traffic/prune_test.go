package traffic

import (
	"testing"
	"time"
)

// 保留规则：证据流量（keepIDs）永不删，保留期内的不删，其余超期的一律清掉。
func TestPruneOlderThanKeepsEvidenceAndRecent(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("打开流量存储失败: %v", err)
	}
	defer tr.Close()

	db := tr.DB()
	now := time.Now().Unix()
	insert := func(id string, ts int64) {
		if _, err := db.Exec(`INSERT INTO exchanges(id, ts, host, method, url_template, url, status,
content_type, req_len, resp_len, path) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			id, ts, "example.com", "GET", "/a", "http://example.com/a", 200, "text/html", 10, 20, "/a"); err != nil {
			t.Fatalf("插入 %s 失败: %v", id, err)
		}
		if _, err := db.Exec(`INSERT INTO exchange_bodies(id, req_head, resp_head) VALUES (?,?,?)`,
			id, "GET /a HTTP/1.1", "HTTP/1.1 200 OK"); err != nil {
			t.Fatalf("插入正文 %s 失败: %v", id, err)
		}
	}
	insert("old-keep", now-48*3600) // 超期但是证据流量
	insert("old-drop", now-48*3600) // 超期且无引用
	insert("fresh", now-3600)       // 保留期内

	n, err := tr.PruneOlderThan(now-24*3600, []string{"old-keep"})
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if n != 1 {
		t.Fatalf("应删除 1 条，实际 %d", n)
	}

	count := func(id string) int {
		var c int
		if err := db.QueryRow(`SELECT count(*) FROM exchanges WHERE id=?`, id).Scan(&c); err != nil {
			t.Fatalf("查询 %s 失败: %v", id, err)
		}
		return c
	}
	if count("old-keep") != 1 {
		t.Fatal("证据流量必须保留")
	}
	if count("old-drop") != 0 {
		t.Fatal("超期流量应删除")
	}
	if count("fresh") != 1 {
		t.Fatal("保留期内的流量不应删除")
	}

	var bodies int
	if err := db.QueryRow(`SELECT count(*) FROM exchange_bodies WHERE id='old-drop'`).Scan(&bodies); err != nil {
		t.Fatalf("查正文失败: %v", err)
	}
	if bodies != 0 {
		t.Fatal("正文应随索引行一并删除")
	}

	var keepTable int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='_prune_keep'`).Scan(&keepTable); err != nil {
		t.Fatalf("查保留表失败: %v", err)
	}
	if keepTable != 0 {
		t.Fatal("_prune_keep 用完应删除，不能留在索引里")
	}
}

// 没有证据流量时，保留表依然要建（空表），不能因为 keepIDs 为空就报错。
func TestPruneOlderThanWithoutKeepIDs(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("打开流量存储失败: %v", err)
	}
	defer tr.Close()

	db := tr.DB()
	now := time.Now().Unix()
	if _, err := db.Exec(`INSERT INTO exchanges(id, ts, host, method, url_template, url, status,
content_type, req_len, resp_len, path) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"old", now-72*3600, "example.com", "GET", "/a", "http://example.com/a", 200, "text/html", 1, 1, "/a"); err != nil {
		t.Fatalf("插入失败: %v", err)
	}
	n, err := tr.PruneOlderThan(now-24*3600, nil)
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if n != 1 {
		t.Fatalf("应删除 1 条，实际 %d", n)
	}
}
