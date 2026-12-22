package server

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Domren/jingwei/db"
	"github.com/Domren/jingwei/scanner"
)

// Explicit opt-in only; the database must be a disposable test database.
// Exercises the real task creation handler, worker, adapter, batches and finish.
func TestCredTaskLiveMySQLPersistsToCompletion(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("JW_CRED_MYSQL_LAB"))
	if addr == "" || os.Getenv("JINGWEI_PG_DSN") == "" {
		t.Skip("requires authorized JW_CRED_MYSQL_LAB and isolated JINGWEI_PG_DSN")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatal(err)
	}
	s, _ := newCredTestServer(t)
	rec := credPost(t, s.createCredTask, map[string]any{
		"name":         "Ubuntu MariaDB live write validation",
		"targets":      []string{addr},
		"protocols":    []string{"mysql"},
		"dict_profile": "builtin",
		"options":      map[string]any{"concurrency": 1, "rate_limit": 5, "budget_seconds": 120},
	})
	if rec.Code != 200 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("invalid creation response: %s err=%v", rec.Body.String(), err)
	}
	deadline := time.NewTimer(150 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		task, err := s.m.pg.GetCredTask(created.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch task.Status {
		case db.CredTaskDone:
			rows, total, err := s.m.pg.ListCredResults(task.ID, db.CredResultFilter{Limit: 1000})
			if err != nil {
				t.Fatal(err)
			}
			if total == 0 || len(rows) != total {
				t.Fatalf("incomplete result rows: total=%d got=%d", total, len(rows))
			}
			counts := map[string]int{}
			for _, row := range rows {
				counts[row.Outcome]++
				if row.Attempts > 0 && !row.ProtocolConfirmed {
					t.Fatalf("attempted row lacks confirmed protocol: id=%d outcome=%s attempts=%d reason=%s", row.ID, row.Outcome, row.Attempts, row.Reason)
				}
				if strings.ContainsRune(row.Banner+row.Reason+row.Evidence, '\x00') {
					t.Fatalf("persisted text contains NUL: id=%d outcome=%s", row.ID, row.Outcome)
				}
			}
			if counts["hit"] == 0 && total != scanner.CredBuiltinDictionaryInfo().Total {
				t.Fatalf("non-hit task must preserve every dictionary result: total=%d", total)
			}
			t.Logf("task=%d status=%s dictionary=%s/%d rows=%d outcomes=%v summary=%v", task.ID, task.Status,
				scanner.CredBuiltinDictVersion, scanner.CredBuiltinDictionaryInfo().Total, total, counts, task.Summary)
			return
		case db.CredTaskFailed, db.CredTaskCanceled:
			t.Fatalf("task=%d status=%s error=%s log=%s", task.ID, task.Status, task.Error, task.Log)
		}
		select {
		case <-deadline.C:
			t.Fatal("live task did not finish")
		case <-ticker.C:
		}
	}
}

// Explicit opt-in only; requires an isolated PostgreSQL test database and an authorized Ubuntu SSH lab.
// The lab account uses a credential present in the builtin dictionary: tomcat/tomcat.
func TestCredTaskLiveSSHFindsBuiltinCredential(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("JW_CRED_SSH_LAB"))
	if addr == "" || os.Getenv("JINGWEI_PG_DSN") == "" {
		t.Skip("requires authorized JW_CRED_SSH_LAB and isolated JINGWEI_PG_DSN")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		t.Fatal(err)
	}
	s, _ := newCredTestServer(t)
	rec := credPost(t, s.createCredTask, map[string]any{
		"name":         "Ubuntu SSH builtin credential hit validation",
		"targets":      []string{addr},
		"protocols":    []string{"ssh"},
		"dict_profile": "builtin",
		"options":      map[string]any{"concurrency": 1, "rate_limit": 5, "budget_seconds": 120},
	})
	if rec.Code != 200 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("invalid creation response: %s err=%v", rec.Body.String(), err)
	}
	deadline := time.NewTimer(150 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		task, err := s.m.pg.GetCredTask(created.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch task.Status {
		case db.CredTaskDone:
			rows, total, err := s.m.pg.ListCredResults(task.ID, db.CredResultFilter{Outcome: "hit", Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			if total != 1 || len(rows) != 1 {
				t.Fatalf("expected exactly one persisted hit, hit_total=%d hit_rows=%d summary=%v log=%s", total, len(rows), task.Summary, task.Log)
			}
			row := rows[0]
			if row.Username != "tomcat" || row.Password != "tomcat" || row.Outcome != "hit" || !row.ProtocolConfirmed {
				t.Fatalf("unexpected hit row: user=%q outcome=%q confirmed=%v", row.Username, row.Outcome, row.ProtocolConfirmed)
			}
			if strings.ContainsRune(row.Banner+row.Reason+row.Evidence, '\x00') {
				t.Fatalf("persisted hit text contains NUL: id=%d", row.ID)
			}
			t.Logf("task=%d status=%s dictionary=%s hit=%s/%s results=%d summary=%v", task.ID, task.Status,
				scanner.CredBuiltinDictVersion, row.Username, row.Password, total, task.Summary)
			return
		case db.CredTaskFailed, db.CredTaskCanceled:
			t.Fatalf("task=%d status=%s error=%s log=%s", task.ID, task.Status, task.Error, task.Log)
		}
		select {
		case <-deadline.C:
			t.Fatal("live SSH hit task did not finish")
		case <-ticker.C:
		}
	}
}
