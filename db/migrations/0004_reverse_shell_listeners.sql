-- 0004 反弹 shell 监听器持久化。
--
-- 背景：监听器原本是纯内存的 map[int64]*ReverseShellListener，进程重启就全丢。
-- 目标端的载荷（socat / bash / python）连不上会立即退出，所以精卫一重启，
-- 已经建立的反弹 shell 就彻底断了，只能重新投递。
--
-- 这里只持久化「配置」——监听地址、端口、回连地址、载荷类型、依附的会话。
-- 连接状态（是否连上、peer、缓冲区）不落库：它们本来就是进程内的瞬时状态，
-- 重启后重新监听即可，存下来反而会误导（重启后不可能「仍然连着」）。
--
-- 恢复语义：精卫启动时读出 enabled=true 的行，重新 bind 端口。bind 失败
-- （端口被别的进程占了）就把该行置为 enabled=false 并记下原因，避免每次重启
-- 都重复失败、也避免留下「以为在监听其实没有」的假状态。
--
-- 端口唯一约束：(bind_host, port) 同一时刻只能有一个监听器。回调地址
-- （callback_host）是告诉目标往哪连的，和 bind 地址可能不同，所以不参与唯一性。
CREATE TABLE IF NOT EXISTS reverse_shell_listeners (
    id              BIGSERIAL PRIMARY KEY,
    session_id      BIGINT REFERENCES intranet_sessions(id) ON DELETE CASCADE,
    bind_host       TEXT NOT NULL DEFAULT '0.0.0.0',
    port            INTEGER NOT NULL,
    callback_host   TEXT NOT NULL DEFAULT '',
    kind            TEXT NOT NULL DEFAULT '',
    enabled         BOOLEAN NOT NULL DEFAULT true,
    note            TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (bind_host, port)
);

CREATE INDEX IF NOT EXISTS idx_reverse_shell_listeners_enabled
    ON reverse_shell_listeners (enabled);

-- 监听器删除时连带清理它的连接审计记录（如果有的话）。
-- 事件表只记录「谁连上来过」，用于事后追溯，不承担状态职责。
CREATE TABLE IF NOT EXISTS reverse_shell_events (
    id              BIGSERIAL PRIMARY KEY,
    listener_id     BIGINT NOT NULL REFERENCES reverse_shell_listeners(id) ON DELETE CASCADE,
    event           TEXT NOT NULL,
    peer            TEXT NOT NULL DEFAULT '',
    detail          TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_reverse_shell_events_listener
    ON reverse_shell_events (listener_id, created_at DESC);
