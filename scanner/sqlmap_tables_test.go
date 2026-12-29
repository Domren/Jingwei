package scanner

import "testing"

func TestParseSQLMapTables(t *testing.T) {
	out := `[15:00:00] [INFO] fetching tables for database: 'testdb'
Database: testdb
[3 tables]
+----------+
| users    |
| orders   |
| products |
+----------+

[15:00:01] [INFO] fetching current database
current database: 'testdb'
`
	tables := ParseSQLMapTables(out)
	if len(tables) != 3 {
		t.Fatalf("want 3 tables, got %d: %v", len(tables), tables)
	}
	want := map[string]bool{"users": true, "orders": true, "products": true}
	for _, tb := range tables {
		if !want[tb] {
			t.Fatalf("unexpected table %q", tb)
		}
	}
}

func TestParseSQLMapTablesEmpty(t *testing.T) {
	if got := ParseSQLMapTables("current database: 'x'\n"); len(got) != 0 {
		t.Fatalf("want no tables, got %v", got)
	}
}
