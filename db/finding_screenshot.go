package db

import (
	"fmt"
	"strings"
	"time"
)

// FindingScreenshot is one evidence screenshot attached to a finding — a PNG
// capture of a replayed request/response (or the affected page) kept for the
// report's 取证 section.
//
// 字节住 blob（BlobHash），Size 是字节数。Data（base64）只为存量行保留：
// 1.9.0 清库后新截图一律不带 base64，读路径先按 hash 取字节再编码。
type FindingScreenshot struct {
	ID        int64     `json:"id"`
	FindingID int64     `json:"finding_id"`
	Caption   string    `json:"caption"`
	Data      string    `json:"data,omitempty"` // base64 PNG; omitted in list responses
	BlobHash  string    `json:"blob_hash,omitempty"`
	Size      int64     `json:"size,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// AddFindingScreenshotRef 登记一张已写进 blob 的截图。
//
// 为什么不再接受 base64：bytea 里塞 base64 会让每次列表都把整张图读进内存，
// 也把数据库体积撑成文件的好几倍（base64 本身膨胀 33%）。
func (d *DB) AddFindingScreenshotRef(findingID int64, caption, hash string, size int64) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO finding_screenshots(finding_id, caption, blob_hash, size, data)
		VALUES($1,$2,$3,$4,'') RETURNING id`, findingID, caption, hash, size).Scan(&id)
	return id, err
}

// AddFindingScreenshotLegacy 是 blob 不可用时的降级写入（base64 入库）。
// 保留它只是为了让截图这种证据永远有去处；正常路径见 AddFindingScreenshotRef。
func (d *DB) AddFindingScreenshotLegacy(findingID int64, caption, dataB64 string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO finding_screenshots(finding_id, caption, data)
		VALUES($1,$2,$3) RETURNING id`, findingID, caption, dataB64).Scan(&id)
	return id, err
}

// ListFindingScreenshots returns a finding's screenshots (bytes omitted unless
// withData) in order. withData 时存量行给 base64，blob 行的 Data 由调用方补。
func (d *DB) ListFindingScreenshots(findingID int64, withData bool) ([]FindingScreenshot, error) {
	sel := "id, finding_id, caption, COALESCE(blob_hash, ''), size, created_at"
	if withData {
		sel = "id, finding_id, caption, COALESCE(blob_hash, ''), size, data, created_at"
	}
	rows, err := d.Query("SELECT "+sel+" FROM finding_screenshots WHERE finding_id=$1 ORDER BY id ASC", findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingScreenshot
	for rows.Next() {
		var e FindingScreenshot
		if withData {
			if err := rows.Scan(&e.ID, &e.FindingID, &e.Caption, &e.BlobHash, &e.Size, &e.Data, &e.CreatedAt); err != nil {
				return nil, err
			}
		} else if err := rows.Scan(&e.ID, &e.FindingID, &e.Caption, &e.BlobHash, &e.Size, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListFindingScreenshotsForFindings bulk-loads evidence screenshots for a set
// of findings, keyed by finding id. Used by the HTML/DOCX report export to
// inline screenshots; blob 行的字节由调用方按 hash 补进来。
// FindingScreenshotBlobHashes 返回这些 finding 关联截图的非空 blob_hash（去重）。
// 删 finding 时，截图行被 ON DELETE CASCADE 级联清掉，但 blob 字节还占着引用——
// 调用方删完行后要拿这份 hash 逐个 Release，否则 blob_objects 里 ref_count 虚高、
// 字节永不回收（F 核对表第 10 项）。
func (d *DB) FindingScreenshotBlobHashes(findingIDs []int64) ([]string, error) {
	if len(findingIDs) == 0 {
		return nil, nil
	}
	ph := make([]string, len(findingIDs))
	args := make([]any, len(findingIDs))
	for i, id := range findingIDs {
		ph[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	rows, err := d.Query(`SELECT DISTINCT blob_hash FROM finding_screenshots
		WHERE blob_hash <> '' AND finding_id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (d *DB) ListFindingScreenshotsForFindings(findingIDs []int64) (map[int64][]FindingScreenshot, error) {
	out := map[int64][]FindingScreenshot{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	ph := make([]string, len(findingIDs))
	args := make([]any, len(findingIDs))
	for i, id := range findingIDs {
		ph[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	rows, err := d.Query(`SELECT id, finding_id, caption, COALESCE(blob_hash, ''), size, data, created_at
		FROM finding_screenshots WHERE finding_id IN (`+strings.Join(ph, ",")+`) ORDER BY finding_id ASC, id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e FindingScreenshot
		if err := rows.Scan(&e.ID, &e.FindingID, &e.Caption, &e.BlobHash, &e.Size, &e.Data, &e.CreatedAt); err != nil {
			return nil, err
		}
		out[e.FindingID] = append(out[e.FindingID], e)
	}
	return out, rows.Err()
}
