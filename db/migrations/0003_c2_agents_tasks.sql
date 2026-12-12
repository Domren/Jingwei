-- 0003 C2：把已落地的 webshell 升级成可编排的 agent。
--
-- 设计取舍：C2 不引入新的传输协议，直接复用 v2 加密通道的 E（exec）操作。
-- 壳模板一个字节都不用改——免杀成果（河马 0 检出）不会因为启用 C2 而回退。
--
--   c2_agents : 一个 webshell 对应一个 agent。sleep/jitter 决定心跳节奏，
--               status 记录存活状态，last_seen/last_latency_ms 供存活判定。
--   c2_tasks  : 任务队列。pending → running → done/failed。
--               平台重启后 pending 任务仍在库里，不会丢。
--
-- 任务结果存 output，不存 token：token 是会话级密钥产物，落库没有意义。
CREATE TABLE IF NOT EXISTS c2_agents (
    id              BIGSERIAL PRIMARY KEY,
    webshell_id     BIGINT NOT NULL UNIQUE REFERENCES webshells(id) ON DELETE CASCADE,
    name            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'idle',
    sleep_seconds   INTEGER NOT NULL DEFAULT 60,
    jitter_percent  INTEGER NOT NULL DEFAULT 20,
    last_seen       TIMESTAMPTZ,
    last_latency_ms INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    failed_beats    INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_c2_agents_status ON c2_agents(status, id);
CREATE INDEX IF NOT EXISTS idx_c2_agents_webshell ON c2_agents(webshell_id);

CREATE TABLE IF NOT EXISTS c2_tasks (
    id          BIGSERIAL PRIMARY KEY,
    agent_id    BIGINT NOT NULL REFERENCES c2_agents(id) ON DELETE CASCADE,
    command     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    output      TEXT NOT NULL DEFAULT '',
    exit_code   INTEGER NOT NULL DEFAULT 0,
    error       TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);

-- 调度器按 (agent, status, id) 取下一个待执行任务，这个顺序保证 FIFO。
CREATE INDEX IF NOT EXISTS idx_c2_tasks_queue ON c2_tasks(agent_id, status, id);
CREATE INDEX IF NOT EXISTS idx_c2_tasks_status ON c2_tasks(status, id);
