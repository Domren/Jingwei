package db_test

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/scanner"
)

// Optional live integration test. Set JW_CRED_MYSQL_LAB to the explicitly
// authorized MariaDB host:port and JINGWEI_PG_DSN to an isolated test database.
// It performs exactly one deliberately invalid authentication attempt, then
// persists the scanner's real result (including wire-derived evidence) to PG.
func TestCredResultsWriteAfterLiveMySQLDeny(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("JW_CRED_MYSQL_LAB"))
	dsn := strings.TrimSpace(os.Getenv("JINGWEI_PG_DSN"))
	if addr == "" || dsn == "" {
		t.Skip("requires JW_CRED_MYSQL_LAB and an isolated JINGWEI_PG_DSN")
	}
	if !strings.Contains(addr, ":") {
		t.Fatalf("JW_CRED_MYSQL_LAB must be host:port, got %q", addr)
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		t.Fatalf("invalid port in JW_CRED_MYSQL_LAB: %q", portText)
	}

	adapter := scanner.CredAdapterFor("mysql")
	if adapter == nil {
		t.Fatal("mysql adapter is not registered")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ep := scanner.CredEndpoint{Host: host, Port: port, Protocol: "mysql"}
	confirmed, _, err := adapter.Identify(ctx, ep)
	if err != nil || !confirmed {
		t.Fatalf("target did not confirm as MySQL/MariaDB: confirmed=%v err=%v", confirmed, err)
	}
	attempt, err := adapter.Try(ctx, ep, scanner.Credential{
		Username: "jw_validation_invalid_user_20261222",
		Password: "not-a-valid-lab-password-7d83a6f5",
	})
	if err != nil {
		t.Fatalf("single deny probe failed: %v", err)
	}
	if attempt.Outcome != scanner.CredDeny {
		t.Fatalf("expected deny, got %q reason=%q", attempt.Outcome, attempt.Reason)
	}
	result := db.CredResult{
		Host: host, Port: port, Protocol: "mysql", ProtocolSource: "explicit",
		ProtocolConfirmed: true, Username: "jw_validation_invalid_user_20261222",
		Password: "not-a-valid-lab-password-7d83a6f5", Outcome: string(attempt.Outcome),
		Banner: attempt.Banner, Evidence: attempt.Evidence(), TLS: attempt.TLS,
		Reason: attempt.Reason, Attempts: 1, ElapsedMS: attempt.Elapsed.Milliseconds(),
	}

	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateCredTask(db.CredTaskInput{Name: "live MySQL write regression", Targets: []string{host}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.InsertCredResults(task.ID, []db.CredResult{result}); err != nil {
		t.Fatalf("live scanner result failed to persist: %v", err)
	}
	rows, total, err := d.ListCredResults(task.ID, db.CredResultFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].Outcome != "deny" {
		t.Fatalf("persisted result mismatch: total=%d rows=%+v", total, rows)
	}
	if strings.ContainsRune(rows[0].Banner+rows[0].Evidence+rows[0].Reason, '\x00') {
		t.Fatalf("persisted text still contains NUL: %+v", rows[0])
	}
	t.Logf("persisted live MySQL deny: task=%d raw_req=%d raw_resp=%d evidence=%d", task.ID,
		len(attempt.RawReq), len(attempt.RawResp), len(rows[0].Evidence))
}
