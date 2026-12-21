-- 0009 LLM 池质量探测：保存每次主动探测结果，并给真实调用统计加时间索引。
-- 质量分由「真实调用成功率/延迟 + 主动探测 + 熔断状态」动态计算，不绑定任何固定配置。
CREATE TABLE IF NOT EXISTS llm_pool_quality (
    profile_id       BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    probe_ok         BOOLEAN NOT NULL DEFAULT false,
    probe_latency_ms INTEGER NOT NULL DEFAULT 0,
    probe_error      TEXT NOT NULL DEFAULT '',
    probed_at        TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
