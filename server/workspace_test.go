package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "outside.txt")
	if err := os.WriteFile(secret, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	s := &Server{m: &Manager{dir: root}}
	for _, rel := range []string{"link/outside.txt", "link/new.txt", "../outside.txt", "/outside.txt"} {
		if path, ok := s.wsResolve(rel); ok {
			t.Errorf("wsResolve(%q) allowed %q", rel, path)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewBufferString("{\"path\":\"link/outside.txt\",\"content\":\"changed\"}"))
	rec := httptest.NewRecorder()
	s.wsWrite(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("write status = %d, want 400", rec.Code)
	}
	data, err := os.ReadFile(secret)
	if err != nil || string(data) != "untouched" {
		t.Fatalf("outside changed: %q, %v", data, err)
	}
	if path, ok := s.wsResolve("nested/new.txt"); !ok || path != filepath.Join(root, "nested", "new.txt") {
		t.Fatalf("valid new path: %q, %v", path, ok)
	}
}

// 工作空间根路径必须映射为 os.Root 可用的 "."，而不是空串。
// os.Root.Stat/Open("") 直接报 "empty path"——历史 bug 让 /api/workspace/list
// 在根路径返回 404（前端工作空间空白），并让报告导出落盘到工作区失败。
func TestWorkspaceRootListsSuccessfully(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "reports"), 0755); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: root}}
	if got := s.wsRel(root); got != "." {
		t.Fatalf("wsRel(root) = %q, want \".\"", got)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/workspace/list?path=", nil)
	rec := httptest.NewRecorder()
	s.wsList(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("workspace root list status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"name":"reports"`)) {
		t.Fatalf("workspace root list missing reports dir: %s", rec.Body.String())
	}
}
