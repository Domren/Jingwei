-- 0002 scan_tasks 父子任务：父任务代表一次专项扫描（1 个 POC + 一批 URL），
-- 引擎派生的 discover/POC 子任务通过 parent_id 挂到父任务下，作为执行明细。
--   is_group = true  : 纯汇总父任务，不进扫描队列，进度由子任务聚合而来。
--   parent_id        : 子任务指向父任务；为 NULL 的普通任务行为不变（向后兼容）。
-- 列表默认隐藏子任务（parent_id IS NOT NULL），调度器排除父任务（is_group）。
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS parent_id BIGINT REFERENCES scan_tasks(id) ON DELETE CASCADE;
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS is_group BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS idx_scan_tasks_parent ON scan_tasks(parent_id, id);
