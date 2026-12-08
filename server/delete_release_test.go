package server

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Domren/jingwei/blob"
	"github.com/Domren/jingwei/db"
)

// 造一条 finding 并挂一张截图，走 deleteFinding handler 删除，
// 断言截图 blob ref_count 归零、文件被回收（F 核对表第 10 项）。
func TestDeleteFindingReleasesScreenshotBlob(t *testing.T) {
	s, pg, dir := d4Server(t)

	task, err := pg.CreateTask("删 finding 释放截图", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer purgeTaskNow(t, pg, task.ID)

	// 用 db 层直接落一条 finding（不走完整 evidenceStore）。
	var fid int64
	err = pg.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		out, e := db.RecordFindingTx(context.Background(), tx, db.RecordFindingInput{
			TaskID:        task.ID,
			ExplorationID: task.ExplorationID,
			VulnClass:     "信息泄露",
			Name:          "截图释放测试",
			Severity:      "low",
			Summary:       "删除后释放截图 blob",
			Evidence:      "无",
			Worker:        "test",
		}, nil)
		if e != nil {
			return e
		}
		fid = out.FindingID
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 挂一张截图进 blob（内容掺 fid，确保 hash 唯一、不与历史 blob 撞引用数）
	png := append([]byte("\x89PNG\r\n\x1a\n"), []byte(strconv.FormatInt(fid, 10))...)
	obj, err := s.m.blobs.Put(png, "image/png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.AddFindingScreenshotRef(fid, "取证", obj.Hash, obj.Size); err != nil {
		t.Fatal(err)
	}
	if st, err := s.m.blobs.Stat(obj.Hash); err != nil || st.Refs != 1 {
		t.Fatalf("blob refs = %v (err=%v), want 1", st, err)
	}
	blobPath := filepath.Join(dir, "blobs", obj.Hash[:2], obj.Hash+".bin")

	// 走删除 handler（内含 Release）
	req := httptest.NewRequest("DELETE", "/api/findings/"+strconv.FormatInt(fid, 10), nil)
	req.SetPathValue("id", strconv.FormatInt(fid, 10))
	w := httptest.NewRecorder()
	s.deleteFinding(w, req)
	if w.Code != 200 {
		t.Fatalf("delete status %d: %s", w.Code, w.Body.String())
	}

	if _, err := s.m.blobs.Stat(obj.Hash); err != blob.ErrNotFound {
		t.Fatalf("blob 未回收（err=%v），ref_count 未归零", err)
	}
	if _, err := os.Stat(blobPath); err == nil {
		t.Fatalf("blob 文件仍残留在磁盘：%s", blobPath)
	}
}
