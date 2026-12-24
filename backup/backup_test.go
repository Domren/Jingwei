package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDSN(t *testing.T) {
	cases := []struct {
		name    string
		dsn     string
		want    conn
		wantErr bool
	}{
		{
			name: "标准带密码",
			dsn:  "postgres://jingwei:secret@127.0.0.1:55432/jingwei?sslmode=disable",
			want: conn{Host: "127.0.0.1", Port: "55432", User: "jingwei", Pass: "secret", DB: "jingwei"},
		},
		{
			name: "缺端口默认 5432",
			dsn:  "postgres://u:p@db/jw",
			want: conn{Host: "db", Port: "5432", User: "u", Pass: "p", DB: "jw"},
		},
		{name: "空 DSN", dsn: "", wantErr: true},
		{name: "协议不对", dsn: "mysql://u:p@h/d", wantErr: true},
		{name: "缺库名", dsn: "postgres://u:p@h:5432/", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseDSN(tc.dsn)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("期望报错，得到 %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("意外报错: %v", err)
			}
			if got != tc.want {
				t.Fatalf("解析结果不一致\n got=%+v\nwant=%+v", got, tc.want)
			}
		})
	}
}

func TestRunRejectsRelativeDataDir(t *testing.T) {
	_, err := Run(context.Background(), Options{DSN: "postgres://u:p@h/d", DataDir: "data"})
	if err == nil || !strings.Contains(err.Error(), "绝对路径") {
		t.Fatalf("相对路径应被拒绝，得到 %v", err)
	}
}

func TestRunRejectsMissingDataDir(t *testing.T) {
	_, err := Run(context.Background(), Options{DSN: "postgres://u:p@h/d", DataDir: "/nonexistent/jw-test-xyz"})
	if err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("不存在的目录应被拒绝，得到 %v", err)
	}
}

func TestRotateKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	var names []string
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, "2026010"+string(rune('1'+i))+"-000000.dump")
		if err := os.WriteFile(p, []byte("PGDMP"), 0o644); err != nil {
			t.Fatal(err)
		}
		ts := base.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
		names = append(names, p)
	}
	// 非 .dump 文件不应被删
	keepTxt := filepath.Join(dir, "note.txt")
	_ = os.WriteFile(keepTxt, []byte("x"), 0o644)

	removed, total, err := rotate(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 3 {
		t.Fatalf("应删除 3 份，实际 %d：%v", len(removed), removed)
	}
	if total != 2 {
		t.Fatalf("应剩 2 份，实际 %d", total)
	}
	// 最旧的两份必须被删，最新的两份必须还在
	for _, i := range []int{0, 1, 2} {
		if _, err := os.Stat(names[i]); !os.IsNotExist(err) {
			t.Fatalf("旧备份 %s 应被删除", names[i])
		}
	}
	for _, i := range []int{3, 4} {
		if _, err := os.Stat(names[i]); err != nil {
			t.Fatalf("新备份 %s 应保留：%v", names[i], err)
		}
	}
	if _, err := os.Stat(keepTxt); err != nil {
		t.Fatalf("非 .dump 文件被误删：%v", err)
	}
}

func TestCheckHeader(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.dump")
	_ = os.WriteFile(good, []byte("PGDMP\x00\x01"), 0o644)
	if err := checkHeader(good); err != nil {
		t.Fatalf("合法文件头被拒: %v", err)
	}
	bad := filepath.Join(dir, "bad.dump")
	_ = os.WriteFile(bad, []byte("NOTPG"), 0o644)
	if err := checkHeader(bad); err == nil {
		t.Fatal("非法文件头应被拒绝")
	}
}
