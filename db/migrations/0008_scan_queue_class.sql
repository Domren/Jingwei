-- 0008 扫描队列分类：不同入口的漏扫任务各走各的并发名额。
--   queue_class='scan'    : 自动化漏扫 / 资产测绘 / 指纹流水线（沿用 scan_concurrency_limit，默认 8）
--   queue_class='poc_run' : POC 库与资产页发起的「纯 POC 漏扫」任务（poc_run_concurrency，默认 4）
-- 父任务(is_group)不进队列，分类只对真实执行的子任务生效；老数据默认 scan，行为不变。
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS queue_class TEXT NOT NULL DEFAULT 'scan';
CREATE INDEX IF NOT EXISTS idx_scan_tasks_queue_class ON scan_tasks(status, queue_class, id);
