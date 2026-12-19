package traffic

import (
	"fmt"
	"strings"
	"time"
)

// PruneOlderThan 删除 cutoff（unix 秒）之前、且不在 keepIDs 里的全部流量。
//
// 保留规则（2026-12-19 口径）：命中漏洞的证据流量永不清理——它们的请求/响应头
// 已经复制进 PG 的 traffic_evidence_snapshots，这里再把原始流量 ID 一起保活，
// 免得复核时翻不到原文；其余流量超过保留期（默认 24 小时）一律清掉。
//
// 加锁粒度：**每批**单独持有 wmu、批间释放。整段持有会把录制一起卡住——
// 在跑任务的证据流量就录不下来了。批次之间睡 50ms 让录制插队。
func (t *Traffic) PruneOlderThan(cutoff int64, keepIDs []string) (int64, error) {
	if !t.pruning.CompareAndSwap(false, true) {
		return 0, fmt.Errorf("已有清理在跑")
	}
	defer t.pruning.Store(false)

	// 保留表：清理期间反复用，建一次即可（不在 wmu 里，避免长时间占锁）
	if _, err := t.db.Exec(`CREATE TABLE IF NOT EXISTS _prune_keep(id TEXT PRIMARY KEY)`); err != nil {
		return 0, fmt.Errorf("建保留表: %w", err)
	}
	if _, err := t.db.Exec(`DELETE FROM _prune_keep`); err != nil {
		return 0, fmt.Errorf("清空保留表: %w", err)
	}
	const insertBatch = 500
	for i := 0; i < len(keepIDs); i += insertBatch {
		end := i + insertBatch
		if end > len(keepIDs) {
			end = len(keepIDs)
		}
		chunk := keepIDs[i:end]
		if len(chunk) == 0 {
			continue
		}
		ph := strings.TrimSuffix(strings.Repeat("(?),", len(chunk)), ",")
		args := make([]any, 0, len(chunk))
		for _, id := range chunk {
			args = append(args, id)
		}
		if _, err := t.db.Exec(`INSERT OR IGNORE INTO _prune_keep(id) VALUES `+ph, args...); err != nil {
			return 0, fmt.Errorf("写保留表: %w", err)
		}
	}

	const deleteBatch = 2000
	var deleted int64
	for {
		if t.stopping() {
			break // 关停中：剩下的留给下次
		}
		n, err := t.pruneBatch(cutoff, deleteBatch)
		if err != nil {
			return deleted, err
		}
		deleted += n
		if n < deleteBatch {
			break
		}
		time.Sleep(50 * time.Millisecond) // 让录制插队
	}

	// 保留表用完即弃，避免在索引里留垃圾
	_, _ = t.db.Exec(`DROP TABLE IF EXISTS _prune_keep`)

	if deleted > 0 {
		t.reclaim() // 内部按 chunk 自行加锁
		t.wmu.Lock()
		err := t.gcBlobs()
		t.wmu.Unlock()
		if err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

// pruneBatch 删一批：加锁 → 先按条件查出一批 ID → 按主键删除 → 提交 → 解锁。
//
// 先查 ID 再按主键删，比让每条 DELETE 语句各自跑一遍「ts < ? AND id NOT IN
// (保留表) LIMIT N」快得多：原来四条语句各扫一遍 5GB 索引，单批就要几分钟，
// 写锁期间录制完全写不进去。
func (t *Traffic) pruneBatch(cutoff int64, limit int) (int64, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()

	rows, err := t.db.Query(`SELECT id FROM exchanges WHERE ts < ? AND id NOT IN (SELECT id FROM _prune_keep) LIMIT ?`,
		cutoff, limit)
	if err != nil {
		return 0, fmt.Errorf("挑选待删流量: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}

	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	n, err := t.deleteWhere(tx, `id IN (`+ph+`)`, args...)
	if err != nil {
		_ = tx.Rollback() //nolint:errcheck // 失败路径，回滚错误无需再报
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("提交清理批次: %w", err)
	}
	return n, nil
}
