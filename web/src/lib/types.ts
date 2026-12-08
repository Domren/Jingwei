// Jingwei domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

// TaskStatus 含 budget 终态（R19 序 4：任务级预算闸门——规划轮数/输入 token 到限收尾）。
export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout" | "budget";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface Task {
  distinct_findings?: FindingDistinctStats;
  id: string;
  remark?: string;
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
  max_rounds?: number; // R19 序 4：规划轮数上限；0/缺省=不限
  max_input_tokens?: number; // R19 序 4：累计输入 token 上限；0/缺省=不限
  stop_reason?: string; // 到限收尾后「为什么停」：超时/轮数/token 上限（终态任务才有）
  scope_granularity?: string; // R19 序 5：授权粒度 ip_port/by_ip（创建必选；空=存量任务旧行为）
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 拆成 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

// FindingReproStep 是一条复现步骤：request/response 是 agent 当时真实收发的原文，
// snapshot_id 指向该步骤对应的已绑定流量报文（可能为空=未关联到抓包）。
export interface FindingReproStep {
  request: string;
  response?: string;
  expected?: string;
  proves?: string;
  snapshot_id?: string;
  match?: string; // request=按请求匹配  position=按顺序匹配
}

// FindingReproduction 是 agent 在记录漏洞时就地写下的结构化复现过程。
export interface FindingParamSource {
  name: string;
  value?: string;
  source: string; // form|json|js|path|query|cookie|header
  url?: string;
  detail?: string;
  inferred?: boolean; // true=无来源（模型推断）
}

export interface FindingReproduction {
  entry_point?: string;
  prerequisites?: string[];
  provenance?: string;
  param_sources?: FindingParamSource[]; // R16：POC 每个参数的来源；给不出来源显式标 inferred
  steps?: FindingReproStep[];
}

export interface Finding {
  case_id?: string;
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  cvss?: number | null; // CVSS v3.1 基础分(0.0-10.0)
  status: FindingStatus;
  summary: string;
  evidence: string;
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  // 原始 HTTP 报文(PoC 原文);非 HTTP 漏洞或未采集时为空。
  http_request?: string;
  http_response?: string;
  // 结构化复现过程(agent 落库时就地记录);为空时页面回退到文字证据。
  reproduction?: FindingReproduction;
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  ts: string;
}

// FindingReviewEvent 是操作员对漏洞的处置留痕(状态/等级/名称/类型/CVSS 变更),
// 构成详情页的「复核时间线」。
export interface FindingReviewEvent {
  id: number;
  finding_id: number;
  action: string; // status | severity | name | vulnclass | cvss
  actor: string;
  note?: string;
  from_val?: string;
  to_val?: string;
  created_at: string;
}

// FindingScreenshot 是绑到漏洞的取证截图(base64 PNG);列表接口默认省略 data。
export interface FindingScreenshot {
  id: number;
  finding_id: number;
  caption: string;
  data?: string; // base64 PNG,with_data=1 时返回
  created_at: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  // 无 LLM 漏扫任务分组:task_id 为空时由 scan_task_id 归属。
  scan_task_id?: number | null;
  scan_task_name?: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

// FindingSystemGroup 是「按任务 → 系统」视图里的一个系统桶(host:port 或裸主机)。
export interface FindingSystemGroup {
  system: string;
  label: string;
  host?: string;
  port?: number;
  service?: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingSystemsPage {
  items: FindingSystemGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 是发现全表聚合(统计卡 + 漏洞类型下拉),服务端计算,不受分页影响。
export interface FindingStats {
  distinct?: FindingDistinctStats;
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  scanTaskId?: string; // 漏扫任务 id;空 = 不按漏扫任务筛选
  query?: string;
  sort?: "severity" | "time";
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
  // 系统 key(svc:<host>:<port> / host:<host> / __none__);空 = 不按系统筛选。
  system?: string;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}


// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量删除任务的逐任务结果。deleted / *_deleted 计数与单任务删除接口一致，
// ok=false 时 error/status 说明这条为什么没删掉（例如仍有 Agent 在跑）。
export interface DeleteTaskBatchItem extends DeleteTaskResult {
  ok: boolean;
  error?: string;
  status?: number;
}

export interface DeleteTasksBatchResult {
  items: DeleteTaskBatchItem[];
  deleted: number;
  failed: number;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warnings?: string[];
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
// req_base64/resp_base64：正文非合法 UTF-8（二进制）时附带，供重发按原始字节交接（R17）。
export interface TrafficDetail {
  req: string;
  resp: string;
  req_base64?: string;
  resp_base64?: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  task_intelligence_enabled: boolean; // 默认关闭；关闭不注入情报工具或提示
  // 自动标题（默认关）：会话标题 / 任务名称各一个开关，保存即生效。
  task_auto_title_enabled: boolean;
  chat_auto_title_enabled: boolean;
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据，默认关闭；不影响人工绑定
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // 独立出口代理(http/https/socks5)，用于访问搜索端点；与记录流量的 MITM 代理无关。空=直连。
  web_search_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  // P1 操作端反溯源：操作会话独立代理链（与任务出口 global_proxy 分开，避免操作指纹混入目标流量）。
  operation_proxy_chain?: string;
  operator_session_isolation?: boolean; // 操作会话与任务执行环境隔离，默认 true
  audit_authorization_ref?: string; // 操作审计导出引用的授权书编号
  // P8 被动线索入口（默认关）：证书透明日志 / DNS 历史，域名走固定 API，不填 URL。
  passive_leads_enabled?: boolean;
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  workers?: number; // 并发工作 agent 数(默认3)；对之后启动的任务生效
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // 隧道/代理并发预算（F6）：同一条隧道上同时允许几个重任务、隧道内单次运行的并发上限。
  tunnel_concurrency_enabled?: boolean;
  tunnel_concurrency_limit?: number;
  tunnel_request_concurrency_limit?: number;
  tunnel_budget_any_proxy?: boolean;
  tunnel_busy?: { endpoint: string; used: number }[];
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也回落到轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent(planner/
  // worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction;每 run 读一次,对
  // 之后启动的 run 生效。
  noa_compaction?: boolean;
  // 确定性目标防护(工具调用范围/资产拦截)的运行时模式:strict|warn|off。
  // 敏感信息外防不受此开关影响,始终强制拦截。
  guard_enforcement?: "off" | "warn" | "strict";
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "manual" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
// 目标策略（范围/禁令）失败关闭的按任务拒绝计数，见 db/guard_denials.go。
export interface GuardDenialStat {
  task_id: number;
  category: string;
  denials: number;
  mode: string;
  last_reason: string;
  last_at: string;
}

/**
 * 按成因汇总的拒绝分布（跨任务）。判断「要不要给这一类加短暂重试」看它：
 * retryable 为真的成因是读库抖动，可重试；其余是策略拒绝，重试不会放行。
 */
export interface GuardDenialCause {
  category: string;
  total: number;
  tasks: number;
  last_24h: number;
  last_reason: string;
  last_at: string;
  retryable: boolean;
  advice: string;
}

export interface GuardDenials {
  window_hours: number;
  mode: string;
  denials: GuardDenialStat[];
  causes?: GuardDenialCause[];
}

export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // 判定提示词;GET 未设置时后端回填内置模板全文
  timeout_seconds: number; // 每次模型审批调用的超时
  retry_count: number; // 审批失败后的额外重试次数，0 = 不重试
  retry_interval_ms: number; // 审批重试间隔（毫秒），0 = 立即重试
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
  incomplete_script_action: "ask" | "model"; // 脚本快照不完整时：人工审查或继续模型审查
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "manual" | "unknown";
  q?: string;
  from?: string;
  to?: string;
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- POC template library (Jingwei) ----
export interface POCTemplate {
  id: number;
  template_id: string;
  name: string;
  severity: string;
  protocol: string;
  cve_id: string;
  cwe_id: string;
  cvss_score: number | null;
  tags: string[];
  author: string;
  description: string;
  references: string[];
  source: string;
  source_url: string;
  digest: string;
  enabled: boolean;
  size_bytes: number;
  content?: string;
  created_at: string;
  updated_at: string;
}

export interface POCStats {
  total: number;
  enabled: number;
  by_severity: Record<string, number>;
  sources: string[];
}

export interface POCRunResult {
  template_id: string;
  name: string;
  severity: string;
  host: string;
  matched_at: string;
  type: string;
  timestamp: string;
  curl_command?: string;
}

export interface POCRunResponse {
  ok: boolean;
  results: POCRunResult[];
  result_count: number;
  stdout: string;
  stderr: string;
  error?: string;
  elapsed_ms: number;
  timed_out: boolean;
  template_count: number;
  target_count: number;
}

// ---- LLM-free automated scanning ----
export type ScanMode = "auto" | "selected" | "full";
export type ScanStatus = "queued" | "running" | "done" | "failed" | "canceled";
export type ScanStage =
  | "queued"
  | "discover"
  | "fingerprint"
  | "match"
  | "scan"
  | "finalize"
  | "done"
  | "failed"
  | "canceled";

export interface ScanTask {
  id: number;
  name: string;
  targets: string[];
  mode: ScanMode;
  poc_ids: number[];
  ports: string;
  min_severity: string;
  fingerprint: boolean;
  create_findings: boolean;
  webshell_inject: boolean;
  webshell_params: Record<string, unknown>;
  rate_limit: number;
  concurrency: number;
  timeout_seconds: number;
  status: ScanStatus;
  stage: ScanStage;
  can_resume: boolean;
  progress: Record<string, unknown>;
  summary: Record<string, unknown>;
  log?: string;
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

export interface ScanTaskInput {
  name?: string;
  targets: string[];
  mode: ScanMode;
  poc_ids?: number[];
  ports: string;
  min_severity?: string;
  fingerprint: boolean;
  create_findings: boolean;
  webshell_inject?: boolean;
  webshell_params?: Record<string, unknown>;
  rate_limit?: number;
  concurrency?: number;
  timeout_seconds?: number;
}

export interface ScanAsset {
  asset_id: number;
  asset_type: string;
  host: string;
  url: string;
  note: string;
  status_code?: number;
  page_title: string;
  technologies: string[];
  created_at: string;
}

export interface ScanResult {
  id: number;
  finding_id?: number;
  template_id: string;
  name: string;
  severity: string;
  host: string;
  matched_at: string;
  type: string;
  curl_command?: string;
  extracted: string[];
  raw?: Record<string, unknown>;
  finding_status?: string;
  created_at: string;
}

// ---- Deep exploitation (verification / exploitation / WAF bypass / webshell) ----
export type DeepTaskKind = "verify" | "exploit" | "waf_bypass" | "webshell_inject";
export type DeepTaskStatus = "queued" | "running" | "done" | "failed" | "canceled";

export interface DeepTask {
  id: number;
  name: string;
  kind: DeepTaskKind;
  target: string;
  params: Record<string, unknown>;
  status: DeepTaskStatus;
  stage: string;
  progress: Record<string, number>;
  summary: Record<string, unknown>;
  scan_task_id?: number;
  auto_run: boolean;
  log?: string;
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

export interface DeepTaskInput {
  name?: string;
  kind: DeepTaskKind;
  target: string;
  params?: Record<string, unknown>;
}

export interface ExploitRecord {
  id: number;
  task_id: number;
  mode: string;
  template_id: string;
  name: string;
  severity: string;
  target: string;
  verdict: string;
  status_code?: number;
  request: string;
  response: string;
  extracted: string[];
  curl_command?: string;
  evidence: string;
  elapsed_ms: number;
  created_at: string;
}

export interface WAFBypassResult {
  id: number;
  task_id: number;
  target: string;
  waf_detected: boolean;
  waf_vendor: string;
  variant: string;
  variant_desc: string;
  method: string;
  path: string;
  status_code?: number;
  resp_length: number;
  verdict: string;
  note: string;
  attempt?: number;
  stop_reason?: string;
  created_at: string;
}

export interface ScanAutoResult {
  tasks: DeepTask[];
  records: ExploitRecord[];
  waf_results: WAFBypassResult[];
}

export interface Webshell {
  id: number;
  name: string;
  url: string;
  shell_type: string;
  protocol: string;
  has_password: boolean;
  has_secret: boolean;
  carrier: string;
  payload_sha256: string;
  key_version: number;
  target: string;
  source: string;
  task_id?: number;
  status: string;
  note: string;
  last_checked?: string;
  last_output: string;
  os_kind: string;
  created_at: string;
  updated_at: string;
}

export interface WebshellInput {
  name?: string;
  url: string;
  shell_type?: string;
  protocol?: string;
  password?: string;
  target?: string;
  source?: string;
  note?: string;
}

// ---- 大马（v2 文件管理）----
export interface ShellFileEntry {
  name: string;
  type: "dir" | "file" | "link" | "other";
  size: number;
  modified: number;
  mode: string;
}

export interface ShellFileList {
  path: string;
  parent: string;
  entries: ShellFileEntry[];
  truncated: boolean;
  chunk_size: number;
  max_read: number;
}

export interface ShellFileChunk {
  path: string;
  offset: number;
  size: number;
  eof: boolean;
  bytes: number;
  data: string; // base64
}

export interface ShellFileWriteResult {
  path: string;
  offset: number;
  written: number;
  size: number;
}

export type ShellFileAction = "delete" | "rename" | "mkdir" | "chmod";

export interface ShellExecInput {
  command: string;
  cwd?: string;
  timeout_seconds?: number;
  /** Only the memory-horse endpoint needs this: it has no cached shell row. */
  os_kind?: string;
}

// One virtual-terminal turn. exit_code is -1 when the target never reported the
// trailer; marker_ok distinguishes "no exit code" from "exit code 0".
export interface ShellExecResult {
  output: string;
  cwd?: string;
  exit_code: number;
  os_kind?: string;
  duration_ms: number;
  timed_out: boolean;
  marker_ok: boolean;
  is_error: boolean;
  note?: string;
}

// exec() 语境下的一条命令该长成什么样（E4）。single 为空时 reason 说明为什么这条路走不通，
// needs_bash 表示单串形式用了只有 bash 认的写法。typed_tokens 是原命令被 exec(String)
// 按空白切碎的结果——缺陷本身。
export interface ShellExecForm {
  command: string;
  os: string;
  needs_shell: boolean;
  constructs: string[];
  argv: string[];
  single: string;
  needs_bash: boolean;
  reason: string;
  typed_tokens: string[];
}

// 签名密钥轮换后的自检与补救（G3）。automatable=false 的那几类，平台只能列出人工步骤：
// 内存马要经父壳重注入，凭据与模型密钥的旧值已经读不出来，只能重填。
export interface SealRow {
  id: number;
  label: string;
}

export interface SealCategoryAudit {
  key: string;
  name: string;
  fix: string;
  automatable: boolean;
  total: number;
  unreadable: number;
  ids: number[];
  rows: SealRow[];
}

export interface SealAudit {
  checked_at: string;
  seal_enabled: boolean;
  categories: SealCategoryAudit[];
  unreadable_total: number;
  query_errors?: string[];
}

export interface SealRemediationItem {
  category: string;
  id: number;
  label: string;
  action: string;
  done: boolean;
  error: string;
  key_version?: number;
  payload_filename?: string;
  payload_sha256?: string;
  payload?: string;
  next: string;
}

export interface SealRemediation {
  dry_run: boolean;
  audit: SealAudit;
  items: SealRemediationItem[];
  reissued: number;
  remaining: number;
  note: string;
  finished_at: string;
}

export interface ShellInfoSection {
  label: string;
  output: string;
}

// The PHP runtime self-report (v2 "I" op); absent on JSP/ASPX and legacy shells.
export interface ShellRuntimeInfo {
  os: string;
  sapi: string;
  php: string;
  file: string;
  dir: string;
  document_root: string;
  script: string;
  user_ini_filename: string;
  user_ini_cache_ttl: number;
  auto_prepend_file: string;
  open_basedir: string;
  disable_functions: string;
  server: string;
  user: string;
  cwd: string;
  tmp: string;
}

export interface ShellInfoResult {
  shell_id: number;
  os_kind: string;
  cwd: string;
  sections: ShellInfoSection[];
  runtime?: ShellRuntimeInfo | null;
  runtime_note: string;
  duration_ms: number;
  marker_ok: boolean;
  note?: string;
}

export interface JavaMemshell {
  id: number;
  webshell_id?: number;
  task_id?: number;
  type: string;
  name: string;
  path: string;
  url: string;
  port: number;
  has_secret: boolean;
  carrier: string;
  target: string;
  container: string;
  servlet_api: string;
  status: string;
  note: string;
  last_checked?: string;
  last_output: string;
  created_at: string;
  updated_at: string;
}

export interface JavaMemshellInput {
  type: string;
  name?: string;
  path?: string;
  port?: number;
}

export interface PHPPersistInput {
  mode?: "auto" | "user_ini" | "htaccess" | string;
  directory?: string;
  filename?: string;
  config_name?: string;
  trigger_url?: string;
  wait_seconds?: number;
  force?: boolean;
  name?: string;
  description?: string;
  ttl_seconds?: number;
}

export interface PHPPersistInfo {
  os?: string;
  sapi?: string;
  php?: string;
  file?: string;
  dir?: string;
  document_root?: string;
  script?: string;
  user_ini_filename?: string;
  user_ini_cache_ttl?: number;
  auto_prepend_file?: string;
  open_basedir?: string;
  disable_functions?: string;
  server?: string;
  user?: string;
  cwd?: string;
  tmp?: string;
}

export interface PHPPersistResult {
  webshell?: Webshell;
  artifact?: IntranetArtifact;
  mode: string;
  directory: string;
  payload_path: string;
  config_path: string;
  trigger_url: string;
  info: PHPPersistInfo;
  verified: boolean;
  pending: boolean;
  user_ini_cache_ttl?: number;
  warnings?: string[];
  note: string;
}

export interface JavaChainsStatus {
  configured: boolean;
  online: boolean;
  url: string;
  callback_host: string;
  bind_host: string;
  error?: string;
}

// ---- Intranet two-phase MVP: sessions / tunnels / scope approvals ----
export interface IntranetSession {
  id: number;
  name: string;
  webshell_id?: number;
  task_id?: number;
  host: string;
  cwd: string;
  status: "active" | "closed" | string;
  transport?: "webshell" | "ssh" | string;
  last_seen?: string;
  metadata: Record<string, unknown>;
  note: string;
  created_at: string;
  updated_at: string;
  webshell_name?: string;
  webshell_url?: string;
  shell_type?: string;
  ssh_port?: number;
  ssh_user?: string;
  ssh_credential_id?: number;
  ssh_dial_host?: string;
  ssh_dial_port?: number;
}

export interface IntranetSessionInput {
  name?: string;
  webshell_id?: number;
  task_id?: number;
  host?: string;
  cwd?: string;
  note?: string;
  transport?: "webshell" | "ssh";
  port?: number;
  user?: string;
  credential_id?: number;
  dial_host?: string;
  dial_port?: number;
}

export interface IntranetSessionEvent {
  id: number;
  session_id: number;
  kind: string;
  command: string;
  output: string;
  is_error: boolean;
  created_at: string;
}

// 凭据台账：口令只写不读，接口只回 has_password（与 webshell 密钥同一套规则）。
export interface IntranetCredential {
  id: number;
  host: string;
  port: number;
  protocol: string;
  url: string;
  username: string;
  has_password: boolean;
  source: string;
  task_id?: number;
  scan_task_id?: number;
  finding_id?: number;
  status: "untested" | "valid" | "invalid" | string;
  evidence: string;
  last_used_at?: string;
  created_at: string;
  updated_at: string;
}

export interface IntranetCredentialInput {
  host?: string;
  port?: number;
  protocol?: string;
  url?: string;
  username: string;
  password: string;
  source?: string;
  task_id?: number;
  evidence?: string;
}

export interface IntranetReuseTarget {
  url: string;
  host?: string;
  status: "valid" | "invalid" | "skipped" | "error" | string;
  username?: string;
  kind?: string;
  request?: string;
  response?: string;
  cookie?: string;
  attempts?: number;
  elapsed_ms?: number;
  error?: string;
  /** 本次尝试新登记出来的凭据 ID（撤销整批时按它回滚；本来就有则为空）。 */
  created_credential_id?: number;
}

/** 一次凭据跨主机复用的批次记录：每一次尝试都在里面，可整体撤销。 */
export interface IntranetCredentialReuse {
  id: number;
  credential_id: number;
  task_id: number;
  total: number;
  valid_count: number;
  invalid_count: number;
  skipped_count: number;
  error_count: number;
  note: string;
  revoked_at?: string;
  created_at: string;
}

export interface IntranetCredentialReuseAttempt {
  id: number;
  reuse_id: number;
  url: string;
  host: string;
  status: string;
  attempts: number;
  elapsed_ms: number;
  error?: string;
  evidence?: string;
  created_credential_id?: number;
  created_at: string;
}

/**
 * One terminal turn on an intranet session. Same shape as a webshell / memory-horse
 * turn on purpose (the server aliases its own outcome type to that struct), so the
 * shared terminal component can drive an SSH session and a landed shell alike and a
 * stopped wait can't be misread as a dead channel.
 */
export type IntranetExecResult = ShellExecResult;

export interface IntranetProbeInfo {
  host?: string;
  kernel?: string;
  user?: string;
  bins?: string[];
  raw?: string;
}

export interface IntranetBatchItem {
  session_id: number;
  name: string;
  result: IntranetExecResult;
  error?: string;
}

export interface IntranetTunnel {
  id: number;
  name: string;
  session_id?: number;
  task_id?: number;
  kind: "socks5" | "port_forward" | "reverse_forward" | string;
  listen_host: string;
  listen_port: number;
  listen_side: "target" | "pivot" | string;
  remote_host: string;
  remote_port: number;
  status: "planned" | "deployed" | "verified" | "failed" | "stopped" | string;
  deploy_command: string;
  verify_command: string;
  teardown_command: string;
  pid?: number;
  evidence: string;
  note: string;
  created_at: string;
  updated_at: string;
}

export interface IntranetTunnelInput {
  name?: string;
  session_id: number;
  task_id?: number;
  kind?: string;
  listen_host?: string;
  listen_port: number;
  listen_side?: string;
  remote_host?: string;
  remote_port?: number;
  deploy_command?: string;
  verify_command?: string;
  teardown_command?: string;
  note?: string;
}

export interface IntranetScopeRequest {
  id: number;
  task_id: number;
  host: string;
  port: number;
  reason: string;
  session_id?: number;
  status: "pending" | "approved" | "rejected" | string;
  decided_note: string;
  decided_at?: string;
  created_at: string;
}

export interface IntranetScopeRequestInput {
  task_id: number;
  host: string;
  port?: number;
  reason?: string;
  session_id?: number;
}

export interface IntranetHandoffInput {
  from_task_id: number;
  name?: string;
  description?: string;
  goal?: string;
  session_ids?: number[];
  tunnel_ids?: number[];
}

// ---- 内网落地物台账与撤离清理 ----
export interface IntranetArtifact {
  id: number;
  task_id?: number;
  session_id?: number;
  host: string;
  kind:
    | "file"
    | "cron"
    | "systemd"
    | "user_systemd"
    | "at"
    | "profile"
    | "ssh_key"
    | "schtasks"
    | "registry"
    | "service"
    | "wmi"
    | "startup"
    | "other"
    | string;
  name: string;
  path: string;
  description: string;
  deploy_command: string;
  revoke_command: string;
  verify_command: string;
  status: "active" | "revoked" | string;
  fingerprint: string;
  evidence: string;
  metadata: Record<string, unknown>;
  expires_at?: string;
  revoked_at?: string;
  created_at: string;
  updated_at: string;
}

export interface IntranetArtifactInput {
  session_id?: number;
  task_id?: number;
  host?: string;
  kind?: string;
  name?: string;
  path?: string;
  description?: string;
  revoke_command: string;
  verify_command?: string;
  ttl_seconds?: number;
  metadata?: Record<string, unknown>;
}

export interface IntranetPersistInput {
  kind:
    | "cron"
    | "systemd"
    | "user_systemd"
    | "at"
    | "profile"
    | "ssh_key"
    | "schtasks"
    | "registry"
    | "service"
    | "wmi"
    | "startup"
    | string;
  name?: string;
  schedule?: string;
  command?: string;
  public_key?: string;
  user?: string;
  description?: string;
  ttl_seconds?: number;
  task_id?: number;
}

export interface IntranetEvacuationItem {
  type: "artifact" | "tunnel" | "resource" | "session" | "webshell" | string;
  id: number;
  kind: string;
  name: string;
  host: string;
  status: string;
  detail?: string;
}

export interface IntranetEvacuationTotals {
  total: number;
  done: number;
  failed: number;
}

export interface IntranetEvacuationScan {
  checked: number;
  present: number;
  gone: number;
  unknown: number;
}

export interface IntranetEvacuationReport {
  task_id: number;
  dry_run: boolean;
  started_at: string;
  finished_at: string;
  artifacts: IntranetEvacuationTotals;
  tunnels: IntranetEvacuationTotals;
  resources: IntranetEvacuationTotals;
  sessions: IntranetEvacuationTotals;
  memshells: IntranetEvacuationTotals;
  webshells: IntranetEvacuationTotals;
  scan: IntranetEvacuationScan;
  items: IntranetEvacuationItem[];
  residual: string[];
  /** 不在台账内的目标侧痕迹（G1）：可能是原有运维配置，也可能是残留，按内容人工判断。 */
  ledger_external?: string[];
  /**
   * 由人声明已清理、平台没连上目标验证的落地物（A5）。
   * 它们不在 artifacts 的计数里：报告不能把「操作员说清掉了」写成「平台验证清除」。
   */
  manual_revoked?: string[];
  /** 痕迹矩阵（G4）：按手段汇总「留下什么 / 怎么验证 / 撤销后还剩什么 / 本次结论」。 */
  traces?: TraceMatrixRow[];
  trace_matrix?: string;
  summary: string;
}

export interface TraceMatrixRow {
  kind: string;
  name: string;
  host: string;
  landed: string[];
  traces: string[];
  residue: string[];
  verify: string;
  verdict: string;
  detail?: string;
}

export interface IntranetEvacuationInput {
  task_id: number;
  dry_run?: boolean;
  close_sessions?: boolean;
  delete_webshells?: boolean;
  scan?: boolean;
  note?: string;
}

// ---- Managed resource ledger & port audit ----
export type ManagedResourceKind = "callback" | "webshell" | "tunnel" | "listener";

export interface ManagedResource {
  id: number;
  kind: ManagedResourceKind | string;
  name: string;
  endpoint: string;
  target: string;
  owner: string;
  task_id?: number;
  status: "active" | "released" | "expired" | string;
  expires_at?: string;
  released_at?: string;
  metadata: Record<string, unknown>;
  note: string;
  created_at: string;
  updated_at: string;
}

export interface PortListener {
  proto: string;
  address: string;
  port: number;
  pid?: number;
  process?: string;
  scope: "loopback" | "wildcard" | "interface" | string;
  managed: boolean;
  managed_id?: number;
  managed_kind?: string;
  platform: boolean;
}

export interface PortAuditResult {
  checked_at: string;
  listeners: PortListener[];
  unmanaged: PortListener[];
  allow_ports: number[];
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  script_capture_status?: "not_applicable" | "complete" | "incomplete";
  script_files?: {
    path: string;
    source?: "file" | "command";
    sha256?: string;
    bytes?: number;
    content?: string;
    complete?: boolean;
    truncated?: boolean;
    read_error?: string;
  }[];
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

export interface UpdateSettings {
  proxy: string;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 下换装只作用于容器可写层，重建容器会退回镜像版本。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否存在可回滚的上一版本（jingwei.old）。 */
  has_backup: boolean;
  /** 本次启动时自更新自举的结论（换装失败 / 已回滚等），无事发生时为空。 */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 当前平台对应的发布包名，以及该 Release 是否真的带了它。 */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时禁用一键更新。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
}

/** /api/update/stream 推送的一条更新进度。 */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅下载阶段有意义（0-100）；其余阶段为 -1。 */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

export interface FindingDistinctStats {
  total: number;
  reports: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unassessed: number;
}
export interface FindingCase {
  id: string;
  task_id: string | null;
  title: string;
  reason: string;
  severity: Severity | "";
  severity_reason: string;
  report?: string;
  version: number;
  report_version: number;
  active: boolean;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  created_at: string;
}
export interface FindingCaseListRow {
  task_name?: string;
  task_description?: string;
  assets?: FindingAsset[];
  asset_count?: number;
  last_found_at?: string;
  case?: FindingCase | null;
  finding?: Finding;
  matched_ids: number[];
}
export interface FindingCasePage {
  matching_reports?: number;
  items: FindingCaseListRow[];
  total: number;
  page: number;
  page_size: number;
  stats: FindingDistinctStats;
}
export interface FindingCaseEvent {
  id: string;
  action: string;
  actor: string;
  reason: string;
  finding_ids: number[];
  created_at: string;
}
export interface FindingCaseDetail {
  case: FindingCase;
  events: FindingCaseEvent[];
}
export interface FindingCaseSuggestion {
  id: string;
  task_id: string;
  left_id: string;
  right_id: string;
  title: string;
  reason: string;
  state: string;
}
export interface FindingCaseReviewRun {
  conversation_id: number;
  task_id: string;
  state: "queued" | "running" | "done" | "failed";
  error: string;
}

export type IntelligenceKind = "credential" | "lead" | "sensitive_data";
export interface CredentialAccount {
  label?: string;
  username?: string;
  password?: string;
  token?: string;
  cookie?: string;
  endpoint?: string;
  protocol?: string;
}
export interface CredentialTraffic {
  id: string;
  url: string;
  method: string;
  status: number;
  side: string;
  excerpt: string;
  accounts: number[];
}
export interface CredentialAnalysis {
  state: "queued" | "processing" | "ready" | "error";
  method?: "rules" | "agent";
  accounts: CredentialAccount[] | null;
  traffic: CredentialTraffic[] | null;
  traffic_state: string;
  traffic_note?: string;
  note?: string;
  error?: string;
  model?: string;
  input_tokens: number;
  output_tokens: number;
  processed_at?: string;
}
export interface CredentialTrafficDetail {
  reference: CredentialTraffic;
  req?: string;
  resp?: string;
  unavailable: boolean;
}
export interface TaskIntelligence {
  credentials?: CredentialAnalysis;
  source_session?: string;
  id: number;
  task_id: number;
  node_id?: number;
  kind: IntelligenceKind;
  title: string;
  content: string;
  evidence: string;
  confidence: "observed" | "inferred";
  status: string;
  asset_ids: number[];
  worker: string;
  created_at: string;
  updated_at: string;
  inherited: boolean;
}
export interface IntelligencePage {
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
  items: TaskIntelligence[];
  total: number;
  counts: Record<IntelligenceKind, number>;
  enabled: boolean;
}

// ---- 客户授权清单（F4） ----
export interface Authorization {
  id: number;
  name: string;
  targets: string[];
  exclusions: string[];
  starts_at?: string;
  ends_at?: string;
  enabled: boolean;
  note: string;
  created_at: string;
}

export interface AuthorizationInput {
  name: string;
  targets: string[];
  exclusions: string[];
  starts_at?: string;
  ends_at?: string;
  enabled?: boolean;
  note?: string;
}

// ---- 内网信息收集脚本（F3） ----
export interface IntranetScript {
  id: string;
  name: string;
  os: string;
  command: string;
  note?: string;
}

export interface IntranetScriptRun {
  id: number;
  session_id?: number;
  script_id: string;
  name: string;
  os: string;
  command: string;
  exit_code?: number;
  status: string;
  output?: string;
  parsed: { kind?: string; count?: number; items?: unknown[] } & Record<string, unknown>;
  created_at: string;
}

// ---- 扫描增量（两次扫描对比） ----
export interface ScanDiffItem {
  template_id: string;
  name: string;
  severity: string;
  host: string;
  matched_at: string;
  key: string;
}

export interface ScanGoneItem extends ScanDiffItem {
  reason: string;
}

export interface ScanSeverityChange extends ScanDiffItem {
  old_severity: string;
  new_severity: string;
}

export interface ScanDiff {
  current_id: number;
  against_id: number;
  current_total: number;
  against_total: number;
  new: ScanDiffItem[];
  gone: ScanGoneItem[];
  severity_changed: ScanSeverityChange[];
}

// ---- 弱口令检测（界面名） ----
export type CredTaskStatus = "queued" | "running" | "done" | "failed" | "canceled";

export interface CredTask {
  id: number;
  name: string;
  targets: string[];
  protocols: string[];
  options: Record<string, unknown>;
  dict_profile: string;
  status: CredTaskStatus;
  stage: string;
  progress: Record<string, number>;
  summary: Record<string, unknown>;
  log?: string;
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

export interface CredResult {
  id: number;
  task_id: number;
  host: string;
  port: number;
  protocol: string;
  protocol_source: string;
  protocol_confirmed: boolean;
  params?: Record<string, string>;
  username: string;
  password: string;
  outcome: string;
  banner?: string;
  evidence?: string;
  tls?: boolean;
  reason?: string;
  attempts: number;
  elapsed_ms: number;
  created_at: string;
}

export interface CredProtocolInfo {
  name: string;
  default_port: number;
  supported: boolean;
  note?: string;
}

export interface CredDict {
  name: string;
  entry_count: number;
  created_at: string;
}

/** 内置字典的一档（core 通用 / vendor 厂商设备）。 */
export interface CredDictTier {
  key: string;
  label: string;
  count: number;
  note: string;
}

/** 内置字典的版本与分档构成，给界面说明「这一版覆盖到哪」。 */
export interface CredBuiltinDictInfo {
  profile: string;
  version: string;
  total: number;
  tiers: CredDictTier[];
  order: string;
}

export interface CredTaskInput {
  name?: string;
  targets: string[];
  protocols: string[];
  options?: Record<string, unknown>;
  dict_profile?: string;
}

// ── ICP 查询 ─────────────────────────────────────────────────────────────────
// 企业名 → 工信部 ICP/IP/域名信息备案管理系统 → 备案记录与域名。
// 三态必须分开：有备案 / 确认无备案（no_record，属正常结果）/ 查询失败（抛错）。
export interface ICPRecord {
  unitName: string;
  unitNature: string;
  siteLicense: string;
  siteName: string;
  siteDomain: string;
  mainLicense: string;
  updateDate: string;
  serviceType: string;
}

// ICP 查询历史（icp_queries 行）：每家企业取最新一条。
export interface ICPQueryHistory {
  id: number;
  company: string;
  query_name: string;
  total: number;
  no_record: boolean;
  domains: string[] | null;
  registered: number;
  records: ICPRecord[] | null;
  note?: string;
  error?: string;
  // 查询来源：ui（页面）/ tool（对话工具）/ prescan（任务预扫）/ batch（批量）
  source?: string;
  task_id?: number;
  created_at: string;
}

// 验证码截图（滑块主图）入库后的元数据；图片本身走 /api/captcha/shots/{id}。
export interface CaptchaShotItem {
  id: number;
  source: string;
  company: string;
  attempt: number;
  kind: string;
  mode: string;
  distance: number;
  width: number;
  height: number;
  bytes: number;
  created_at: string;
}

export interface ICPQueryResult {
  company: string;
  total: number;
  no_record: boolean;
  domains: string[] | null;
  registered: number;
  records: ICPRecord[] | null;
  note?: string;
}

// ── 子域名枚举（C3）──────────────────────────────────────────────────────────
export type SubdomainTaskStatus = "queued" | "running" | "done" | "failed" | "canceled";

export interface SubdomainTask {
  id: number;
  name: string;
  targets: string[];
  options: Record<string, unknown>;
  status: SubdomainTaskStatus;
  stage: string;
  progress: Record<string, unknown>;
  summary: Record<string, unknown>;
  log?: string;
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

export interface SubdomainRecordEntry {
  type: string;
  values: string[];
}

export interface SubdomainResult {
  id: number;
  task_id: number;
  name: string;
  root: string;
  /** 来源：input（直接给出）、dict（字典命中）、public（公开接口）。 */
  source: string;
  records: SubdomainRecordEntry[];
  ips: string[];
  /** 与泛解析基线一致：不是这个域名自己的子域名，而是 `*` 的答复。 */
  wildcard: boolean;
  /** 写进资产台账后的编号；为空表示这条没进资产图。 */
  asset_id?: number | null;
  created_at: string;
}

export interface SubdomainTaskInput {
  name?: string;
  targets: string[];
  options?: Record<string, unknown>;
}

export interface SubdomainOptionsInfo {
  builtin_words?: number;
  public_sources?: string[];
  default_ports?: string;
  default_timeout?: number;
  max_queries?: number;
  note?: string;
}

// ---- 漏洞报告 ----
export interface ReportTemplate {
  id: number;
  name: string;
  builtin: boolean;
  size: number;
  created_at: string;
}

export interface VulnReport {
  id: number;
  name: string;
  template_id: number | null;
  finding_ids: number[];
  status: string;
  created_at: string;
  updated_at: string;
}
