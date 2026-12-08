package db

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"time"
)

// CaptchaScreenshotCap 是验证码截图的保留上限。超过后按 id 从旧到新丢弃（覆盖），
// 始终只留最近 1 万张：批量查 ICP 时每家企业可能产生好几张，不设上限会把库撑爆；
// 设了上限又不会丢最近的可回溯证据。
const CaptchaScreenshotCap = 10000

// CaptchaShot 是一次验证码截图（滑块主图 / 点选图）。
type CaptchaShot struct {
	Source   string // icp / login / …
	Company  string // 触发的企业名（ICP）或账号
	Attempt  int    // 第几次尝试
	Kind     string // drag（求解成功，带拖拽距离）/ fail（求解失败）
	Mode     string // 求解方式：页内灰方块 / 平台模板匹配
	Distance int    // 拖拽距离（CSS px）
	Image    []byte // PNG 原始字节
	Meta     json.RawMessage
}

// CaptchaShotRow 是列表用的元数据（不含 image，避免一次把几十 MB 传给前端）。
type CaptchaShotRow struct {
	ID        int64  `json:"id"`
	Source    string `json:"source"`
	Company   string `json:"company"`
	Attempt   int    `json:"attempt"`
	Kind      string `json:"kind"`
	Mode      string `json:"mode"`
	Distance  int    `json:"distance"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Bytes     int    `json:"bytes"`
	CreatedAt string `json:"created_at"`
}

// SaveCaptchaScreenshot 写入一张验证码截图，并把总量裁到 CaptchaScreenshotCap。
// 返回新行 id、本次因超限被删掉的条数、错误。
func (d *DB) SaveCaptchaScreenshot(shot *CaptchaShot) (int64, int, error) {
	if d == nil || shot == nil || len(shot.Image) == 0 {
		return 0, 0, nil
	}
	w, h := 0, 0
	if cfg, _, err := image.DecodeConfig(bytes.NewReader(shot.Image)); err == nil {
		w, h = cfg.Width, cfg.Height
	}
	var meta any
	if len(shot.Meta) > 0 {
		meta = string(shot.Meta)
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO captcha_screenshots (source, company, attempt, kind, mode, distance, width, height, bytes, image, meta)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb) RETURNING id`,
		shot.Source, shot.Company, shot.Attempt, shot.Kind, shot.Mode, shot.Distance,
		w, h, len(shot.Image), shot.Image, meta).Scan(&id)
	if err != nil {
		return 0, 0, err
	}
	// 覆盖：把「第 10001 新」那张及更老的整段删掉。不足上限时子查询为 NULL，
	// `id <= NULL` 不命中任何行，等于空操作。
	res, terr := d.Exec(`
DELETE FROM captcha_screenshots
WHERE id <= (SELECT id FROM captcha_screenshots ORDER BY id DESC OFFSET $1 LIMIT 1)`,
		CaptchaScreenshotCap)
	if terr != nil {
		return id, 0, fmt.Errorf("trim captcha_screenshots: %w", terr)
	}
	deleted := 0
	if n, e := res.RowsAffected(); e == nil {
		deleted = int(n)
	}
	return id, deleted, nil
}

// ListCaptchaScreenshots 返回最新截图元数据（可按来源过滤）与当前总量。
func (d *DB) ListCaptchaScreenshots(limit int, source string) ([]CaptchaShotRow, int, error) {
	if limit <= 0 {
		limit = 24
	}
	if limit > 200 {
		limit = 200
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM captcha_screenshots`).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := `SELECT id, source, company, attempt, kind, mode, distance, width, height, bytes, created_at
FROM captcha_screenshots`
	args := []any{}
	if source != "" {
		q += ` WHERE source = $1`
		args = append(args, source)
	}
	q += fmt.Sprintf(` ORDER BY id DESC LIMIT %d`, limit)
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]CaptchaShotRow, 0, limit)
	for rows.Next() {
		var (
			r  CaptchaShotRow
			ts time.Time
		)
		if err := rows.Scan(&r.ID, &r.Source, &r.Company, &r.Attempt, &r.Kind, &r.Mode,
			&r.Distance, &r.Width, &r.Height, &r.Bytes, &ts); err != nil {
			return nil, 0, err
		}
		r.CreatedAt = ts.UTC().Format(time.RFC3339)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// GetCaptchaScreenshot 取一张截图的原始字节与元数据（供 HTTP 直接回图）。
func (d *DB) GetCaptchaScreenshot(id int64) ([]byte, CaptchaShotRow, error) {
	var (
		r   CaptchaShotRow
		ts  time.Time
		img []byte
	)
	err := d.QueryRow(`SELECT id, source, company, attempt, kind, mode, distance, width, height, bytes, created_at, image
FROM captcha_screenshots WHERE id=$1`, id).
		Scan(&r.ID, &r.Source, &r.Company, &r.Attempt, &r.Kind, &r.Mode,
			&r.Distance, &r.Width, &r.Height, &r.Bytes, &ts, &img)
	r.CreatedAt = ts.UTC().Format(time.RFC3339)
	return img, r, err
}
