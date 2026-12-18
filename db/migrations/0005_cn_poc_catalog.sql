-- 国产软件 POC 目录：与 nuclei 官方同步隔离的分类/指纹元数据。
-- poc_templates 仍存实际可执行的 nuclei YAML，点击「POC 同步」只追加 source='nuclei' 的模板，
-- 不删除、不覆盖 source='cn_catalog' 等本地条目；本表记录本土软件的厂商/产品/分类/指纹对应关系。
CREATE TABLE IF NOT EXISTS poc_catalog (
    id              BIGSERIAL PRIMARY KEY,
    template_id     TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL DEFAULT '',
    vendor          TEXT NOT NULL DEFAULT '',
    product         TEXT NOT NULL DEFAULT '',
    category        TEXT NOT NULL DEFAULT '',
    fingerprint     TEXT NOT NULL DEFAULT '',
    tags            JSONB NOT NULL DEFAULT '[]'::jsonb,
    cve_id          TEXT NOT NULL DEFAULT '',
    cnvd_id         TEXT NOT NULL DEFAULT '',
    severity        TEXT NOT NULL DEFAULT 'info',
    source_repo     TEXT NOT NULL DEFAULT '',
    source_url      TEXT NOT NULL DEFAULT '',
    original_format TEXT NOT NULL DEFAULT '',
    confidence      TEXT NOT NULL DEFAULT 'medium',
    enabled         BOOLEAN NOT NULL DEFAULT true,
    note            TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_poc_catalog_vendor ON poc_catalog(vendor);
CREATE INDEX IF NOT EXISTS idx_poc_catalog_category ON poc_catalog(category);
CREATE INDEX IF NOT EXISTS idx_poc_catalog_fingerprint ON poc_catalog(fingerprint);
CREATE INDEX IF NOT EXISTS idx_poc_catalog_tags ON poc_catalog USING gin(tags);
DROP TRIGGER IF EXISTS trg_poc_catalog_upd ON poc_catalog;
CREATE TRIGGER trg_poc_catalog_upd BEFORE UPDATE ON poc_catalog
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
