package db

import (
	"time"
)

// PoolQuality 是一次主动探测的持久化结果。动态 LLM 池用它参与质量评分，
// 进程重启后仍能沿用上一次探测结论（随后会被新一轮探测覆盖）。
type PoolQuality struct {
	ProfileID      int64
	ProbeOK        bool
	ProbeLatencyMS int
	ProbeError     string
	ProbedAt       *time.Time
	UpdatedAt      time.Time
}

// LoadPoolQuality 读取所有已探测配置的最后结果。
func (d *DB) LoadPoolQuality() (map[int64]PoolQuality, error) {
	rows, err := d.Query(`SELECT profile_id, probe_ok, probe_latency_ms, probe_error, probed_at, updated_at FROM llm_pool_quality`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]PoolQuality{}
	for rows.Next() {
		var q PoolQuality
		var probed *time.Time
		if err := rows.Scan(&q.ProfileID, &q.ProbeOK, &q.ProbeLatencyMS, &q.ProbeError, &probed, &q.UpdatedAt); err != nil {
			return nil, err
		}
		q.ProbedAt = probed
		out[q.ProfileID] = q
	}
	return out, rows.Err()
}

// SavePoolQuality 覆盖写入一条探测结果。
func (d *DB) SavePoolQuality(q PoolQuality) error {
	_, err := d.Exec(`INSERT INTO llm_pool_quality(profile_id, probe_ok, probe_latency_ms, probe_error, probed_at, updated_at)
VALUES ($1,$2,$3,$4,$5,now())
ON CONFLICT (profile_id) DO UPDATE SET
  probe_ok=EXCLUDED.probe_ok, probe_latency_ms=EXCLUDED.probe_latency_ms,
  probe_error=EXCLUDED.probe_error, probed_at=EXCLUDED.probed_at, updated_at=now()`,
		q.ProfileID, q.ProbeOK, q.ProbeLatencyMS, q.ProbeError, q.ProbedAt)
	return err
}

// UsageByProfileWindow 统计最近 window 分钟内每个 profile 的真实调用质量：
// calls / ok / 平均与最近延迟。profile_name 为空的行归到 "(未标记)"。
// 只有 llm_usage（常开计量表）参与，不依赖已关闭的 llm_records。
func (d *DB) UsageByProfileWindow(window time.Duration) (map[string]ProfileUsageQuality, error) {
	rows, err := d.Query(`SELECT COALESCE(NULLIF(profile_name,''),'(未标记)'),
		COUNT(*), COUNT(*) FILTER (WHERE status='ok'),
		COALESCE(AVG(latency_ms),0)::int, COALESCE(MAX(latency_ms),0)
		FROM llm_usage WHERE ts >= now() - $1::interval GROUP BY 1`, window.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ProfileUsageQuality{}
	for rows.Next() {
		var name string
		var q ProfileUsageQuality
		if err := rows.Scan(&name, &q.Calls, &q.OK, &q.AvgLatencyMS, &q.MaxLatencyMS); err != nil {
			return nil, err
		}
		out[name] = q
	}
	return out, rows.Err()
}

// ProfileUsageQuality 是真实调用窗口内的质量统计。
type ProfileUsageQuality struct {
	Calls        int
	OK           int
	AvgLatencyMS int
	MaxLatencyMS int
}
