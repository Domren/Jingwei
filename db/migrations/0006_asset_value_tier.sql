-- 资产价值分层与蜜罐标记（2026-12-18）。
-- value_tier: high / medium / low / honeypot；is_honeypot=true 的资产后续扫描直接跳过。
ALTER TABLE assets ADD COLUMN IF NOT EXISTS value_tier TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS is_honeypot BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS open_port_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_av2_honeypot ON assets(is_honeypot) WHERE is_honeypot = true;
CREATE INDEX IF NOT EXISTS idx_av2_value_tier ON assets(value_tier) WHERE value_tier <> '';
