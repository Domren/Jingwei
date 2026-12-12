package db

import (
	"os"
	"testing"
)

// openC2TestDB 打开测试库。没有 JINGWEI_PG_DSN 时跳过——DB 层测试都是集成测试，
// 和 blob / credentials 那批一样依赖真实 Postgres。
func openC2TestDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("JINGWEI_PG_DSN")
	if dsn == "" {
		t.Skip("未设置 JINGWEI_PG_DSN，跳过 C2 DB 集成测试")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// seedC2Webshell 造一个 webshell 记录，供 agent 外键引用。
func seedC2Webshell(t *testing.T, d *DB, url string) int64 {
	t.Helper()
	var id int64
	err := d.QueryRow(`INSERT INTO webshells (name, url, shell_type, status, os_kind)
		VALUES ($1,$2,'php','alive','posix') RETURNING id`, "c2-upsert-test", url).Scan(&id)
	if err != nil {
		t.Fatalf("造 webshell 失败: %v", err)
	}
	t.Cleanup(func() {
		// agent 表有 ON DELETE CASCADE，删 webshell 会连带删 agent。
		_, _ = d.Exec(`DELETE FROM webshells WHERE id=$1`, id)
	})
	return id
}

// TestCreateC2AgentUpsertsConfig 同一个 webshell 重复注册要更新配置而不是原样返回。
//
// 早期实现直接返回已有记录，name/sleep/jitter 被静默忽略：调用方 POST 了新名字，
// 列表里却查不到，后续按名字取 agent 拿到空，一路表现为 404 空响应。
func TestCreateC2AgentUpsertsConfig(t *testing.T) {
	d := openC2TestDB(t)
	wsID := seedC2Webshell(t, d, "http://c2-upsert-test.local/shell.php")

	first, created, err := d.CreateC2Agent(C2AgentInput{
		WebshellID: wsID, Name: "first_name", SleepSeconds: 20, JitterPercent: 40,
	})
	if err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	if !created {
		t.Error("首次注册应 created=true")
	}
	if first.Name != "first_name" {
		t.Errorf("name = %q, want first_name", first.Name)
	}

	// 第二次：改名 + 改 sleep，created 必须是 false（复用）。
	second, created, err := d.CreateC2Agent(C2AgentInput{
		WebshellID: wsID, Name: "second_name", SleepSeconds: 30, JitterPercent: 50,
	})
	if err != nil {
		t.Fatalf("重复注册失败: %v", err)
	}
	if created {
		t.Error("同一 webshell 重复注册应 created=false（复用）")
	}
	if second.ID != first.ID {
		t.Errorf("应复用同一个 agent：id %d vs %d", second.ID, first.ID)
	}
	if second.Name != "second_name" {
		t.Errorf("name 应更新为 second_name，实际 %q", second.Name)
	}
	if second.SleepSeconds != 30 {
		t.Errorf("sleep 应更新为 30，实际 %d", second.SleepSeconds)
	}
	if second.JitterPercent != 50 {
		t.Errorf("jitter 应更新为 50，实际 %d", second.JitterPercent)
	}
}

// TestCreateC2AgentKeepsUnsetFields 留空的字段要保持原样：
// 只想改 sleep 的请求不能把 name 清空。
func TestCreateC2AgentKeepsUnsetFields(t *testing.T) {
	d := openC2TestDB(t)
	wsID := seedC2Webshell(t, d, "http://c2-keep-test.local/shell.php")

	if _, _, err := d.CreateC2Agent(C2AgentInput{
		WebshellID: wsID, Name: "keep_me", SleepSeconds: 20, JitterPercent: 40,
	}); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}

	// 只传 sleep，name 与 jitter 留空/为 0。
	got, created, err := d.CreateC2Agent(C2AgentInput{WebshellID: wsID, SleepSeconds: 45})
	if err != nil {
		t.Fatalf("部分更新失败: %v", err)
	}
	if created {
		t.Error("应为复用")
	}
	if got.Name != "keep_me" {
		t.Errorf("name 应保持 keep_me，实际 %q", got.Name)
	}
	if got.SleepSeconds != 45 {
		t.Errorf("sleep 应更新为 45，实际 %d", got.SleepSeconds)
	}
	if got.JitterPercent != 40 {
		t.Errorf("jitter 应保持 40，实际 %d", got.JitterPercent)
	}
}

// TestCreateC2AgentRejectsMissingWebshell 没给 webshell_id 要报错而不是建空 agent。
func TestCreateC2AgentRejectsMissingWebshell(t *testing.T) {
	d := openC2TestDB(t)
	if _, _, err := d.CreateC2Agent(C2AgentInput{Name: "x"}); err == nil {
		t.Error("webshell_id 为 0 时应报错")
	}
}
