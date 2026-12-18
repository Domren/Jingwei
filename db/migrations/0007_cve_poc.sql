-- CVE 情报与 POC 采集（2026-12-18）。
-- cve_intel 保存 NVD 的 CVE 元数据与「是否目标（高危+低利用难度+免认证+网络可达）」判定；
-- poc_templates 存实际可执行模板（source='cve_poc'），与官方 nuclei 同步互不覆盖。
CREATE TABLE IF NOT EXISTS cve_intel (
    cve_id            TEXT PRIMARY KEY,
    cvss_score        DOUBLE PRECISION,
    severity          TEXT NOT NULL DEFAULT '',
    vector            TEXT NOT NULL DEFAULT '',
    attack_vector     TEXT NOT NULL DEFAULT '',
    attack_complexity TEXT NOT NULL DEFAULT '',
    auth_required     TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    refs              JSONB NOT NULL DEFAULT '[]'::jsonb,
    published_at      TIMESTAMPTZ,
    is_target         BOOLEAN NOT NULL DEFAULT false,
    priority          INTEGER NOT NULL DEFAULT 0,
    poc_status        TEXT NOT NULL DEFAULT 'none',
    poc_count         INTEGER NOT NULL DEFAULT 0,
    last_checked_at   TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cve_intel_target ON cve_intel(is_target, priority DESC);
CREATE INDEX IF NOT EXISTS idx_cve_intel_poc ON cve_intel(poc_status);
DROP TRIGGER IF EXISTS trg_cve_intel_upd ON cve_intel;
CREATE TRIGGER trg_cve_intel_upd BEFORE UPDATE ON cve_intel
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS cve_poc_runs (
    id          BIGSERIAL PRIMARY KEY,
    kind        TEXT NOT NULL DEFAULT '',
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    fetched     INTEGER NOT NULL DEFAULT 0,
    created     INTEGER NOT NULL DEFAULT 0,
    updated     INTEGER NOT NULL DEFAULT 0,
    skipped     INTEGER NOT NULL DEFAULT 0,
    error       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cve_poc_runs_started ON cve_poc_runs(started_at DESC);
