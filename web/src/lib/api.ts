// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import type { ChatMention } from "@/lib/chat-mentions";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetFilter,
  AssetFilterFacets,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  Audit,
  Authorization,
  AuthorizationInput,
  BatchCategoryItem,
  BatchControlItem,
  ChatAttachment,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  CredBuiltinDictInfo,
  CredDict,
  CredentialTrafficDetail,
  CredProtocolInfo,
  CredResult,
  CredTask,
  CredTaskInput,
  DailyTokenBucket,
  DeepTask,
  DeepTaskInput,
  DeleteTaskOptions,
  DeleteTaskResult,
  DeleteTasksBatchResult,
  Edge,
  EvidenceBodyPreview,
  EvidenceCandidateItem,
  ExploitRecord,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingCaseDetail,
  FindingCasePage,
  FindingCaseReviewRun,
  FindingCaseSuggestion,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingReviewEvent,
  FindingScreenshot,
  FindingStats,
  FindingStatus,
  FindingSystemsPage,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  GuardDenials,
  ICPQueryHistory,
  ICPQueryResult,
  IntelligencePage,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  IntranetArtifact,
  IntranetArtifactInput,
  IntranetBatchItem,
  IntranetCredential,
  IntranetCredentialInput,
  IntranetCredentialReuse,
  IntranetCredentialReuseAttempt,
  IntranetEvacuationInput,
  IntranetEvacuationReport,
  IntranetExecResult,
  IntranetHandoffInput,
  IntranetPersistInput,
  IntranetProbeInfo,
  IntranetReuseTarget,
  IntranetScopeRequest,
  IntranetScopeRequestInput,
  IntranetScript,
  IntranetScriptRun,
  IntranetSession,
  IntranetSessionEvent,
  IntranetSessionInput,
  IntranetTunnel,
  IntranetTunnelInput,
  JavaChainsStatus,
  JavaMemshell,
  JavaMemshellInput,
  JudgeConfig,
  JudgeUsage,
  LLMPoolStatus,
  LLMProfile,
  LLMRetryOverride,
  LLMRetryPolicy,
  ManagedResource,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PHPPersistInput,
  PHPPersistResult,
  POCRunResponse,
  POCStats,
  POCTemplate,
  PortAuditResult,
  PromptVar,
  PromptVersion,
  ReportTemplate,
  ScanAsset,
  ScanAutoResult,
  ScanDiff,
  ScanResult,
  ScanTask,
  ScanTaskInput,
  SealAudit,
  SealRemediation,
  SessionTokenUsage,
  Settings,
  Severity,
  ShellExecForm,
  ShellExecInput,
  ShellExecResult,
  ShellFileAction,
  ShellFileChunk,
  ShellFileList,
  ShellFileWriteResult,
  ShellInfoResult,
  SkillCall,
  SkillItem,
  Stats,
  SubdomainOptionsInfo,
  SubdomainResult,
  SubdomainTask,
  SubdomainTaskInput,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskGoal,
  TaskIntelligence,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UpdateCheck,
  UpdateSettings,
  UsageStats,
  VulnReport,
  WAFBypassResult,
  Webshell,
  WebshellInput,
  WorkspaceFile,
  WorkspaceListing,
  WorkspaceSearchResult,
} from "@/lib/types";

export type ApiInit = RequestInit & { skipAuthRedirect?: boolean; timeoutMs?: number };

// 滑块验证码图片与几何信息。答案 (answerX) 只存在服务端，客户端提交拖动后的
// 拼图左边缘像素坐标，由 /api/auth/login 一次性校验。
export interface SliderCaptchaChallenge {
  id: string;
  background: string;
  piece: string;
  width: number;
  height: number;
  piece_x: number;
  piece_y: number;
  piece_size: number;
  max_x: number;
  expires_in: number;
}

export interface SliderCaptchaAnswer {
  id: string;
  x: number;
}

export async function http<T>(path: string, init?: ApiInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const { skipAuthRedirect, ...fetchInit } = init ?? {};
  // 会话凭据是 HttpOnly Cookie，浏览器自动携带；不再读取或注入 Bearer token。
  const r = await fetch(`/api${path}`, {
    ...fetchInit,
    // 动态数据接口一律不走浏览器缓存：轮询必须拿到服务端最新结果。
    cache: "no-store",
    credentials: "same-origin",
    headers: {
      ...(fetchInit.body ? { "Content-Type": "application/json" } : {}),
      ...(fetchInit.headers as Record<string, string> | undefined),
    },
  });
  if (!r.ok) {
    const fallback = `${fetchInit.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    // 认证端点自己处理 401（例如密码错误）；其余接口的 401 表示会话失效。
    // 失效 cookie 已由服务端在响应中清除，整页跳转后 proxy 不会再弹回主界面。
    if (r.status === 401 && !skipAuthRedirect && !path.startsWith("/auth/") && typeof window !== "undefined") {
      window.location.replace("/login");
    }
    throw new Error(message);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend — no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// 浏览器会自动携带同站 Cookie；token 绝不放进 URL（会进入代理日志和浏览历史）。
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# Jingwei（精卫）渗透测试报告 — Acme Corp

## 概览
- 范围：acme.com（含 www / admin / api / shop / vpn 子域）
- 已确认发现：6 项（高危 3 · 中危 3 · 低危 2）
- 引擎模式：exploring

## 关键发现
1. **[高] 后台默认口令** admin.acme.com admin/admin123 → 可完全接管后台。
2. **[高] SQL 注入** www.acme.com/search?q= → 可读取 acme_prod 库。
3. **[高] IDOR** api.acme.com/v1/orders?id= → 可越权读取他人订单（含手机号/地址）。
4. **[中] 反射型 XSS**、**暴露 .git 源码**、**登录无速率限制**。

## 建议
- 后台强制改密 + 启用 MFA、封禁默认口令。
- search 接口参数化查询、输出编码。
- API 增加对象级授权校验（IDOR）、更换强 JWT 密钥。

> （demo）本报告由 mock 数据生成，仅用于界面演示。`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  return `${base}${path}`;
}

export function openSSE(path: string): EventSource {
  const url = sseUrl(path);
  const target = new URL(url, window.location.href);
  // Same-origin streams already send cookies. Only opt into cross-port cookies
  // for the local Next/Go dev pair; keep custom remote SSE endpoints unchanged.
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname);
  return new EventSource(url, { withCredentials: local && target.hostname === window.location.hostname });
}

// get 走同一套 http 实现，额外把 ApiInit.timeoutMs 变成 AbortController 超时：
// 轮询接口响应变慢时请求会在超时后被中止，不会无限堆积占满浏览器连接池。
const get = <T>(p: string, init?: ApiInit) => {
  const { timeoutMs = 12000, ...rest } = init ?? {};
  if (timeoutMs <= 0) return http<T>(p, rest);
  const ctl = new AbortController();
  const abort = () => ctl.abort();
  if (rest.signal?.aborted) ctl.abort();
  else rest.signal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(abort, timeoutMs);
  return http<T>(p, { ...rest, signal: ctl.signal }).finally(() => {
    clearTimeout(timer);
    rest.signal?.removeEventListener("abort", abort);
  });
};
const post = <T>(p: string, body?: unknown, init?: ApiInit) =>
  http<T>(p, { ...init, method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams 把发现页的筛选条件序列化成 query string。列表 / 分组 /
// 资产树 / 导出共用同一份,新增筛选项只改这里(后端也只解析这一份)。
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.scanTaskId) p.set("scan_task_id", q.scanTaskId);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  if (q.system) p.set("system", q.system);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.q?.trim()) query.set("q", filter.q.trim());
  if (filter.from) query.set("from", filter.from);
  if (filter.to) query.set("to", filter.to);
  return query.toString();
}

export const api = {
  // 后端应用版本号（release 时由 ldflags 注入，默认 "dev"）。
  health: () => get<{ ok: boolean; service: string; version: string }>("/health"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  authSession: () => get<{ authenticated: boolean; username: string }>("/auth/session", { skipAuthRedirect: true }),
  authCaptcha: () => get<SliderCaptchaChallenge>("/auth/captcha"),
  // 后端默认不校验滑块（JINGWEI_AUTH_CAPTCHA=on 时才要求），此处保持可选，
  // 需要时仍可传入挑战答案。
  login: (password: string, captcha?: SliderCaptchaAnswer) =>
    post<{ ok: boolean }>(
      "/auth/login",
      { username: "Jingwei", password, captcha_id: captcha?.id, captcha_x: captcha?.x },
      { skipAuthRedirect: true },
    ),
  initPassword: (password: string, captcha?: SliderCaptchaAnswer) =>
    post<{ ok: boolean }>(
      "/auth/init",
      { password, captcha_id: captcha?.id, captcha_x: captcha?.x },
      { skipAuthRedirect: true },
    ),
  logout: () => post<{ ok: boolean }>("/auth/logout", {}, { skipAuthRedirect: true }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks", { timeoutMs: 8000 }).then((r) => ({
      tasks: arr(r.tasks),
      active: r.active ?? "",
    })),
  tasksWithTimeout: (timeoutMs = 8000) =>
    get<{ tasks: Task[]; active: string }>("/tasks", { timeoutMs }).then((r) => ({
      tasks: arr(r.tasks),
      active: r.active ?? "",
    })),
  // 全局追踪：渗透任务 + POC 漏扫批次 + 子域名枚举的聚合快照（首页 5s 轮询）。
  // findings/scan_results 为全表真实口径（不再从截断数组累加）。
  overview: () =>
    get<{
      ts: number;
      server: { version: string; uptime_secs: number };
      tasks: { items: Task[]; counts: Record<string, number> };
      scans: { items: ScanTask[]; counts: Record<string, number>; total?: number };
      subdomains: { items: SubdomainTask[]; counts: Record<string, number> };
      findings?: {
        total: number;
        pending: number;
        confirmed: number;
        confirmed_critical: number;
        confirmed_high: number;
        confirmed_medium: number;
        confirmed_low: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
        distinct_total: number;
      };
      scan_results?: { total: number; with_finding: number; last_24h: number; last_24h_with_finding: number };
    }>("/overview"),

  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    description: string;
    goal: string;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    maxRounds?: number; // R19 序 4：任务级预算闸门——规划轮数上限；0/省略=不限
    maxInputTokens?: number; // R19 序 4：任务级预算闸门——累计输入 token 上限；0/省略=不限
    scopeGranularity: string; // R19 序 5：授权粒度，必选：ip_port | by_ip（表单强制选择）
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      max_rounds: input.maxRounds ?? 0,
      max_input_tokens: input.maxInputTokens ?? 0,
      scope_granularity: input.scopeGranularity,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = 后端归一到默认 600(10min)
      coverage_enabled: input.coverageEnabled ?? true, // 默认开;false=关闭资产覆盖度功能
      intercept_rules: input.interceptRules ?? [], // 任务级资产拦截规则
    }),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (id: string, input: { name?: string; pinned?: boolean; remark?: string }) =>
    patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // categoryId 省略/undefined = 移出分类（后端收到 null）
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  // 批量删除一次请求完成，后端逐个任务做运行时收尾；失败的任务在 items 里单独报告。
  deleteTasksBatch: (ids: string[], options: DeleteTaskOptions) =>
    post<DeleteTasksBatchResult>("/tasks/delete/batch", { ids, ...options }),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel 专用:soft(默认,假删除,意图置 deleted + 记删除原因)| hard(真删除,级联移除独占子孙)。
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // 重跑一条没跑成功的意图(blocked/exhausted/stopped)：置回 open，worker 会重新认领、从头再跑。
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // 批量重跑本任务全部 blocked 意图（一次网络/LLM 断连导致多条 blocked 时一键全部重试）。
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // 资产测试覆盖度(粗估，供参考)：范围内资产被 fact 碰过的占比 + 按类型的 总数/已测。
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // 资产覆盖度功能是否开启；false 时其余字段为零值
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // 资产覆盖图：范围内全部资产 + 连接用的根域名/公司节点，含 tested/in_scope。
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  // 全局 llm_usage 聚合（仪表盘新版 token 视图）：按 profile 总量 + 按天分桶。
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // ---- 目标管理（总览）----
  // 本任务全部目标（text/vulnclass/state）。
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // 人工新增目标：写入图谱并通知 planner、复活任务。
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // 人工修改目标文本（及 vulnclass）：通知 planner「由 old 变为 new」、复活任务。
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // 人工删除目标（硬删除）：通知 planner，删除不复活任务。
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- 操作约束管理（总览）----
  // 本任务全部操作约束（allow/deny）。
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // 新增约束（不通知 planner，下一轮规划自然读到）。
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // 修改约束（文本 + allow/deny）。
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // 删除约束。
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- 任务级资产拦截/允许规则（总览）----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // 本任务测试范围列表（含继承自来源任务的范围）。
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // 手动新增一条测试范围（kind=company/root_domain/subdomain/ip/cidr）。
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // 删除本任务的一条测试范围。
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // 某资产在本任务里关联的意图 / 事实 / 发现（覆盖图节点抽屉用）。
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceSearch: (q: string, limit = 200) =>
    get<WorkspaceSearchResult>(`/workspace/search?q=${encodeURIComponent(q)}&limit=${limit}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await fetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status}`);
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`（demo）${path} 的下载内容示例。`], { type: "text/plain" });
    } else {
      const r = await fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`);
      if (!r.ok) throw new Error(`下载失败: ${r.status}`);
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  // 企业「更新」：一键重跑 ICP 查询 + 子域名枚举 + 资产测绘。
  // ICP 走后台（上游可能几分钟），接口立刻返回已发起的任务清单。
  refreshCompany: (id: number) =>
    post<{
      company_id: number;
      company_name: string;
      icp_started: boolean;
      icp_note?: string;
      domains: string[];
      nets: string[];
      subdomain_task_id?: number;
      subdomain_created: boolean;
      subdomain_error?: string;
      scan_task_id?: number;
      scan_created: boolean;
      scan_error?: string;
    }>(`/companies/${id}/refresh`, {}),
  // 结构化筛选（关键词 + 多维），服务端分页。列表与导出共用同一套条件。
  assetsFiltered: (filter: AssetFilter, limit = 50, offset = 0) => {
    const sp = new URLSearchParams();
    if (filter.q?.trim()) sp.set("q", filter.q.trim());
    if (filter.type) sp.set("type", filter.type);
    if (filter.company_id) sp.set("company_id", String(filter.company_id));
    if (filter.task_id) sp.set("task_id", String(filter.task_id));
    if (filter.value_tier) sp.set("value_tier", filter.value_tier);
    if (filter.status_class) sp.set("status_class", filter.status_class);
    if (filter.port) sp.set("port", String(filter.port));
    if (filter.tech) sp.set("tech", filter.tech);
    if (filter.service_type) sp.set("service_type", filter.service_type);
    if (filter.honeypot) sp.set("honeypot", filter.honeypot);
    if (filter.has_finding) sp.set("has_finding", "1");
    if (filter.sort) sp.set("sort", filter.sort);
    sp.set("limit", String(limit));
    sp.set("offset", String(offset));
    return get<{ count: number; total: number; assets: Asset[]; has_more: boolean }>(
      `/assets/filter?${sp.toString()}`,
      { timeoutMs: 30000 },
    ).then((r) => ({
      assets: r?.assets ?? [],
      total: r?.total ?? 0,
      hasMore: r?.has_more ?? false,
    }));
  },
  // 筛选器各维度的可选值与计数（下拉框用）。
  assetFilterFacets: () => get<AssetFilterFacets>("/assets/filter/facets", { timeoutMs: 30000 }),
  // 导出：走 fetch + blob，浏览器不会因 Basic Auth 弹窗，也不会把长 URL 塞进历史记录。
  exportAssets: async (filter: AssetFilter, format: "csv" | "json" = "csv", ids?: number[]) => {
    const sp = new URLSearchParams();
    if (filter.q?.trim()) sp.set("q", filter.q.trim());
    if (filter.type) sp.set("type", filter.type);
    if (filter.company_id) sp.set("company_id", String(filter.company_id));
    if (filter.task_id) sp.set("task_id", String(filter.task_id));
    if (filter.value_tier) sp.set("value_tier", filter.value_tier);
    if (filter.status_class) sp.set("status_class", filter.status_class);
    if (filter.port) sp.set("port", String(filter.port));
    if (filter.tech) sp.set("tech", filter.tech);
    if (filter.service_type) sp.set("service_type", filter.service_type);
    if (filter.honeypot) sp.set("honeypot", filter.honeypot);
    if (filter.has_finding) sp.set("has_finding", "1");
    if (filter.sort) sp.set("sort", filter.sort);
    if (ids?.length) sp.set("ids", ids.join(","));
    sp.set("format", format);
    const r = await fetch(`/api/assets/export?${sp.toString()}`, {
      cache: "no-store",
      credentials: "same-origin",
    });
    if (!r.ok) {
      let message = `导出失败：${r.status}`;
      try {
        const payload = (await r.json()) as { error?: unknown };
        if (typeof payload.error === "string" && payload.error.trim()) message = payload.error.trim();
      } catch {
        /* 非 JSON 错误体，沿用状态码文案 */
      }
      throw new Error(message);
    }
    const blob = await r.blob();
    const cd = r.headers.get("Content-Disposition") ?? "";
    const m = /filename="([^"]+)"/.exec(cd);
    const name = m?.[1] ?? `jingwei-assets.${format}`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return { name, size: blob.size };
  },
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (企业 + 资产范围；归属唯一来源) ----
  // 企业列表要带每家的范围规则与资产数，数据量大时给足超时，
  // 免得机器高负载下被 12 秒默认值掐断。
  companies: () => get<Company[]>("/companies", { timeoutMs: 60000 }).then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  // One request for the whole selection: the backend deletes the list in a single
  // transaction and re-evaluates asset ownership once. ids missing server-side are
  // skipped, so `deleted` can be lower than the number submitted.
  deleteCompaniesBatch: (ids: number[], deleteAssets = false) =>
    post<{ deleted: number; assets_deleted: number; requested: number }>("/companies/delete/batch", {
      ids,
      delete_assets: deleteAssets,
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingIDs: (q: Omit<FindingQuery, "page" | "pageSize">) => {
    const p = findingFilterParams(q);
    return get<{ ids: number[]; count: number }>(`/exploration/findings/ids?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingSystems 取某个任务(或当前筛选)下按系统(host:port)聚合的漏洞数量,
  // 供「按任务 → 系统」视图展开任务组时使用。
  findingSystems: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingSystemsPage>(`/exploration/findings/systems?${p.toString()}`);
  },
  // findingAssetTree 取「按资产」视图的左侧树:只含有发现的资产及其祖先,
  // 节点带子树聚合计数。不分页——树是导航结构,一次取完。
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),

  findingCases: (q: FindingQuery, originalRows = false) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    if (originalRows) p.set("original_rows", "1");
    return get<FindingCasePage>(`/exploration/finding-cases?${p}`);
  },
  getFindingCase: (id: string, contextTask?: string) =>
    get<FindingCaseDetail>(
      `/exploration/finding-cases/${id}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingCaseMembers: (id: string, page = 1, pageSize = 20, contextTask?: string) =>
    get<FindingsPage>(
      `/exploration/finding-cases/${id}/members?page=${page}&limit=${pageSize}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  removeFindingCaseMember: (id: string, fid: string, reason: string) =>
    http<{ ok: boolean }>(`/exploration/finding-cases/${id}/members/${fid}`, {
      method: "DELETE",
      body: JSON.stringify({ reason }),
    }),
  findingCaseSuggestions: (task?: string) =>
    get<FindingCaseSuggestion[]>(
      `/exploration/finding-case-suggestions${task ? `?task_id=${encodeURIComponent(task)}` : ""}`,
    ),
  resolveFindingCaseSuggestion: (id: string, accept: boolean) =>
    post<{ case_id: string }>(`/exploration/finding-case-suggestions/${id}`, { accept }),
  reviewFindingCases: (ids: string[]) =>
    post<{ runs: { conversation_id: number; task_id: string }[] }>("/exploration/finding-case-review", {
      finding_ids: ids,
    }),
  regenerateFindingCase: (id: string, contextTask?: string) =>
    post<{ runs: { conversation_id: number; task_id: string }[] }>(
      `/exploration/finding-case-review${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { case_id: id },
    ),
  findingCaseReviewRuns: () => get<FindingCaseReviewRun[]>("/exploration/finding-case-review"),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),
  // exportFindings 触发发现页导出并下载文件。scope=selected 时传 ids(finding_id 列表);
  // scope=filtered 时传当前筛选(沿用 FindingQuery 的筛选字段);scope=all 忽略筛选。
  exportFindings: async (opts: {
    format: "docx" | "md-single" | "md-zip" | "client-md" | "html" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
    includeOriginals?: boolean;
    consolidated?: boolean;
    /** external = 对外交付版：后端只保留已确认/已修复/已处理/风险接受的条目。 */
    audience?: "internal" | "external";
    scopeNote?: string;
  }): Promise<{ filename: string; workspacePath: string; excluded: number }> => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    p.set("mode", opts.consolidated === false ? "raw" : "consolidated");
    p.set("include_originals", String(opts.includeOriginals ?? false));
    if (opts.audience === "external") p.set("audience", "external");
    if (opts.scopeNote) p.set("scope_note", opts.scopeNote);
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`);
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();
    // 文件名优先取后端 Content-Disposition,取不到则用默认名。
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const workspacePath = r.headers.get("X-Workspace-Path") ?? "";
    const excluded = Number(r.headers.get("X-Findings-Excluded") ?? "0") || 0;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return { filename, workspacePath, excluded };
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  // 核验台：反查本任务窗口内同接口、尚未绑定的候选请求（match 说明推荐依据）。
  findingCandidates: (id: string, contextTask?: string) =>
    get<{
      candidates: EvidenceCandidateItem[];
      target: string;
      method: string;
      window_start?: number;
      bound?: number;
      note?: string;
    }>(
      `/exploration/findings/${id}/traffic/candidates${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: "下载失败" }));
      throw new Error(error.error ?? "下载失败");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // 漏洞链路:该漏洞节点回溯到任务初始节点的子图(节点 + 关系)。
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // 一次保存漏洞的名称/类别/严重等级(发现列表行内编辑用),只传出现的字段。
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus; cvss?: number },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // 设置 CVSS 基础分(0.0-10.0),后端会留一条复核时间线事件。
  setFindingCvss: (id: string, cvss: number) => patch<Finding>(`/exploration/findings/${id}`, { cvss }),
  // 复核时间线:该漏洞的处置留痕(状态/等级/CVSS 变更)。
  findingEvents: (id: string) =>
    get<{ events: FindingReviewEvent[] }>(`/exploration/findings/${encodeURIComponent(id)}/events`).then((r) =>
      arr(r.events),
    ),
  // 取证截图列表;withData=true 时返回 base64 数据用于展示。
  findingScreenshots: (id: string, withData = false) =>
    get<{ screenshots: FindingScreenshot[] }>(
      `/exploration/findings/${encodeURIComponent(id)}/screenshots${withData ? "?with_data=1" : ""}`,
    ).then((r) => arr(r.screenshots)),
  // 上传一张取证截图(base64 PNG)。
  addFindingScreenshot: (id: string, caption: string, data: string) =>
    post<{ id: number }>(`/exploration/findings/${encodeURIComponent(id)}/screenshots`, { caption, data }),
  // 自动取证:用该漏洞已绑定的真实报文渲染一张取证面板(带北京时间时钟 + 命中高亮)。
  autoFindingScreenshot: (id: string) =>
    post<{ id: number }>(`/exploration/findings/${encodeURIComponent(id)}/screenshot/auto`),
  // 页面取证:用无头浏览器打开目标地址,把渲染后的页面截成图(用户看到的页面)。
  pageFindingScreenshot: (id: string) =>
    post<{ id: number }>(`/exploration/findings/${encodeURIComponent(id)}/screenshot/page`),
  // 删除漏洞:移除 findings 记录 + 来源探索节点(从发现列表/任务发现 Tab/探索图一并消失)。
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  // 批量删除:一次事务删掉勾选的全部漏洞，deleted 为实际删除条数（已消失的会被跳过）。
  deleteFindingsBatch: (ids: string[]) =>
    post<{ deleted: number; requested: number }>("/exploration/findings/delete/batch", {
      ids: ids.map(Number),
    }),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // 播报板:服务端按创建顺序分页的探索节点(默认最新在前)。
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since !== undefined) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  // 全平台最新活动（跨任务，过滤 usage），仪表盘活动流用。
  activityLatest: (opts?: { since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (opts?.since !== undefined) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: (Activity & { task_id?: string; task_name?: string })[]; cursor: number }>(
      `/exploration/activity/latest?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  // 请求重发：把改过的报文按字节发给目标，返回原始响应（不落库，落库走抓包代理）。
  repeaterSend: (payload: {
    method?: string;
    url: string;
    headers?: Record<string, string>;
    body?: string;
    // R17：二进制正文（multipart 文件上传）的无损通道，优先于 body。
    body_base64?: string;
    timeout_ms?: number;
    insecure_skip_verify?: boolean;
    use_recording_proxy?: boolean;
  }) =>
    post<{
      status: number;
      status_text: string;
      proto: string;
      headers: Record<string, string[]>;
      body: string;
      body_truncated: boolean;
      body_bytes: number;
      elapsed_ms: number;
      url: string;
      error?: string;
    }>("/repeater/send", payload),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  intelligence: (scope: "tasks" | "assets", id: string, query: URLSearchParams) =>
    get<IntelligencePage>(`/${scope}/${id}/intelligence?${query.toString()}`),
  intelligenceDetail: (scope: "tasks" | "assets", id: string, intelligenceId: number) =>
    get<TaskIntelligence>(`/${scope}/${id}/intelligence/${intelligenceId}`),
  updateIntelligence: (taskId: number, intelligenceId: number, status: string) =>
    patch<{ updated: boolean }>(`/tasks/${taskId}/intelligence/${intelligenceId}`, { status }),
  retryCredentials: (taskId: number, intelligenceId: number) =>
    post<{ queued: boolean }>(`/tasks/${taskId}/intelligence/${intelligenceId}/credentials/retry`),
  credentialTraffic: (scope: "tasks" | "assets", scopeId: string, intelligenceId: number, trafficId: string) =>
    get<CredentialTrafficDetail>(
      `/${scope}/${scopeId}/intelligence/${intelligenceId}/traffic/${encodeURIComponent(trafficId)}`,
    ),
  settings: () => get<Settings>(`/settings`),
  basicAuthSettings: () => get<{ enabled: boolean; username: string; password_set: boolean }>("/settings/basic-auth"),
  setBasicAuthSettings: (settings: { enabled: boolean; username: string; password: string }) =>
    put<{ enabled: boolean; username: string; password_set: boolean }>("/settings/basic-auth", settings),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // ---- 漏洞 IM 推送 ----
  // 渠道是多实例资源（同一类型可配多个机器人、各有过滤规则），因此独立成组，
  // 不塞进扁平的 settings 键值里。
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH 语义：只提交要改的字段。config 里的掩码值原样回传即表示「保持原值」。
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // 同步发一条测试消息；失败时后端会把渠道的原始错误回传，供排查配置。
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const r = await fetch(`/api/report${tq(task)}`);
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // 方式1 文件上传:落到会话/任务工作目录 uploads/，返回可供 agent Read 的相对路径。
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await fetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      body: fd,
    });
    if (!r.ok) throw new Error(`上传失败: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // 用该配置真实的收发模式来测，别让"流式能通、非流式不通"漏到会话里
    session_header_key = "", // 非空=测试请求也带该自定义会话头（值为一次性 session id）
  ) =>
    // reply = 模型实际回复(已截断);一个字都不回的配置后端直接判失败
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // ""(不发送)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(不发送)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // 轮询顺位，越大越先用
    pool_exclude?: boolean; // true=不作为故障转移目标
    streaming?: boolean; // true(默认)=流式 | false=非流式
    max_tokens?: number; // 单次回复输出上限；0=不发送，由服务端默认值决定
    max_tokens_field?: string; // ""=max_tokens(默认) | "max_completion_tokens"（仅 openai 格式）
    session_header_key?: string; // 非空=每次请求带该 HTTP 头，头值=当前会话 session id；""=不发送
    retry?: LLMRetryOverride; // 本配置的重试覆盖；各项留 0 = 跟随全局重试策略
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // 轮询链的实际顺序 + 各配置的熔断状态。
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // 清除熔断，让下一次调用立刻重试该配置；不传 id = 全部清除。
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // 全局重试策略（五层各自的次数+间隔）。全 0 = 全部走内置默认。
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // 收尾提示词(超时/步数耗尽的 settlement 提示);prompt 空串=清除覆盖、用内置默认;
  // max_turns 省略则不动、传 0=用内置默认轮数
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // 任务级超时收尾词(仅 worker/planner);prompt 空=清除、用内置默认
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (仅自定义 agent)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number=绑定；null=解绑(跟随任务/全局)；缺省=不动
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (内置工具目录) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools (自定义工具)
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- skills (文件系统) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. 已存在 / 缺少 SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const r = await fetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || `上传失败(${r.status})`);
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill，按名称) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules（资产拦截：全局黑名单） ----
  authorizations: () => get<{ authorizations: Authorization[] }>("/authorizations").then((r) => arr(r.authorizations)),
  createAuthorization: (input: AuthorizationInput) => post<Authorization>("/authorizations", input),
  deleteAuthorization: (id: number) => del<{ deleted: boolean }>(`/authorizations/${id}`),
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (全局工具拦截范围) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const r = await fetch("/api/intercept/tool-config");
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const r = await fetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (模型兜底审批,全局配置) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),
  interceptGuardDenials: (hours = 168) => get<GuardDenials>(`/intercept/guard/denials?hours=${hours}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // 各工具调用次数；沿用列表的 task/q 筛选，统计的是整个结果集而非当前页。
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- POC template library (Jingwei) ----
  pocs: (params?: {
    q?: string;
    severity?: string;
    source?: string;
    protocol?: string;
    enabled?: string;
    page?: number;
    size?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.q) sp.set("q", params.q);
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.source) sp.set("source", params.source);
    if (params?.protocol) sp.set("protocol", params.protocol);
    if (params?.enabled) sp.set("enabled", params.enabled);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ pocs: POCTemplate[]; total: number }>(`/pocs?${sp}`);
  },
  poc: (id: number) => get<POCTemplate>(`/pocs/${id}`),
  pocStats: () => get<POCStats>("/pocs/stats"),
  createPoc: (input: { content: string; source?: string; source_url?: string }) => post<POCTemplate>("/pocs", input),
  updatePoc: (id: number, input: { name?: string; severity?: string; description?: string; enabled?: boolean }) =>
    patch<POCTemplate>(`/pocs/${id}`, input),
  deletePoc: (id: number) => del<{ deleted: number }>(`/pocs/${id}`),
  runPocs: (input: { ids: number[]; targets: string[]; timeout_seconds?: number }) =>
    post<POCRunResponse>("/pocs/run", input),
  // 任务模式：目标不设上限，父任务 + 每目标子任务，队列默认 4 并发，结果自动入库。
  scanPocs: (input: {
    ids: number[];
    targets?: string[];
    asset_ids?: number[];
    name?: string;
    timeout_seconds?: number;
    concurrency?: number;
    rate_limit?: number;
    proxy?: string;
  }) =>
    post<{
      task: ScanTask;
      target_count: number;
      template_count: number;
      concurrency: number;
      queue_class: string;
    }>("/pocs/scan", input),
  syncNucleiPocs: () => post<{ started: boolean }>("/pocs/sync-nuclei", {}),
  nucleiSyncStatus: () =>
    get<{
      running: boolean;
      stage: string;
      total: number;
      imported: number;
      dup: number;
      failed: number;
      started_at?: string;
      finished_at?: string;
      error?: string;
    }>("/pocs/sync-nuclei"),

  // ---- LLM-free automated scanning ----
  scans: (params?: { limit?: number; offset?: number; status?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.limit != null) sp.set("limit", String(params.limit));
    if (params?.offset != null) sp.set("offset", String(params.offset));
    if (params?.status && params.status !== "all") sp.set("status", params.status);
    if (params?.q?.trim()) sp.set("q", params.q.trim());
    const qs = sp.toString();
    return get<{ scans: ScanTask[]; total: number }>(`/scans${qs ? `?${qs}` : ""}`);
  },
  scan: (id: number) => get<ScanTask>(`/scans/${id}`),
  createScan: (input: ScanTaskInput) => post<ScanTask>("/scans", input),
  cancelScan: (id: number) => post<{ canceled: boolean }>(`/scans/${id}/cancel`, {}),
  rerunScan: (id: number) => post<ScanTask>(`/scans/${id}/rerun`, {}),
  /** 续扫：只跑未完成/失败的分片（失败或已取消、且留有分片计划的任务可用）。 */
  resumeScan: (id: number) => post<{ resumed: boolean }>(`/scans/${id}/resume`, {}),
  /** 暂停：排队/运行中的任务停住但不是终态，之后可以原样放回队列。 */
  pauseScan: (id: number) => post<{ paused: boolean; id: number }>(`/scans/${id}/pause`, {}),
  /** 恢复：把暂停的任务放回队列；有 POC 分片检查点的会从检查点续跑。 */
  unpauseScan: (id: number) => post<{ resumed: boolean; id: number }>(`/scans/${id}/unpause`, {}),
  /** 批量暂停/恢复扫描任务（升级、腾资源时一次要停上千条）。 */
  controlScansBatch: (input: { ids: number[]; action: "pause" | "unpause" }) =>
    post<{ action: string; changed: number; total: number; items: { id: number; ok: boolean; status?: string }[] }>(
      "/scans/control/batch",
      input,
    ),
  deleteScan: (id: number) => del<{ deleted: number }>(`/scans/${id}`),
  deleteScans: (ids: number[]) => post<{ deleted: number }>("/scans/delete/batch", { ids }),
  scanAssets: (id: number) => get<{ assets: ScanAsset[] }>(`/scans/${id}/assets`),
  scanResults: (id: number) => get<{ results: ScanResult[] }>(`/scans/${id}/results`),
  scanAuto: (id: number) => get<ScanAutoResult>(`/scans/${id}/auto`),
  scanDiff: (id: number, against?: number) => get<ScanDiff>(`/scans/${id}/diff${against ? `?against=${against}` : ""}`),

  // ---- 弱口令检测（界面名） ----
  credProtocols: () =>
    get<{
      protocols: CredProtocolInfo[];
      dictionaries: string[];
      dicts?: CredDict[];
      /** 内置字典的版本与分档（core / vendor）；导入档没有版本，不在这里。 */
      builtin_dict?: CredBuiltinDictInfo;
      outcomes: string[];
    }>("/credscan/protocols"),
  saveCredDict: (name: string, content: string) => post<CredDict>("/credscan/dicts", { name, content }),
  deleteCredDict: (name: string) => del<{ deleted: boolean }>(`/credscan/dicts/${encodeURIComponent(name)}`),
  credTasks: (limit = 50) => get<{ tasks: CredTask[] }>(`/credscan/tasks?limit=${limit}`),
  credTask: (id: number) => get<{ task: CredTask; counts: Record<string, number> }>(`/credscan/tasks/${id}`),
  createCredTask: (input: CredTaskInput) => post<CredTask>("/credscan/tasks", input),
  cancelCredTask: (id: number) => post<{ canceled: boolean }>(`/credscan/tasks/${id}/cancel`, {}),
  pauseCredTask: (id: number) => post<{ paused: boolean; id: number }>(`/credscan/tasks/${id}/pause`, {}),
  unpauseCredTask: (id: number) => post<{ resumed: boolean; id: number }>(`/credscan/tasks/${id}/unpause`, {}),
  deleteCredTask: (id: number) => del<{ deleted: number }>(`/credscan/tasks/${id}`),
  deleteCredTasks: (ids: number[]) => post<{ deleted: number }>("/credscan/tasks/batch-delete", { ids }),
  downloadCredReport: async (id: number, internal: boolean): Promise<string> => {
    const r = await fetch(`/api/credscan/tasks/${id}/report?internal=${internal ? 1 : 0}`);
    if (!r.ok) throw new Error(`report: ${r.status}`);
    const blob = await r.blob();
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `credscan-${id}.md`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return filename;
  },
  credTaskResults: (id: number, params?: { outcome?: string; host?: string; offset?: number; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.outcome) sp.set("outcome", params.outcome);
    if (params?.host) sp.set("host", params.host);
    sp.set("offset", String(params?.offset ?? 0));
    sp.set("limit", String(params?.limit ?? 500));
    return get<{ results: CredResult[]; total: number }>(`/credscan/tasks/${id}/results?${sp}`);
  },

  // ---- ICP 查询 ----
  // 企业名 → 工信部备案查询 → 备案记录/域名，命中的域名可直接进资产台账。
  // 单次实测 8~50s（取决于滑块要试几次），批量请串行并留间隔。
  icpQuery: (company: string) => post<ICPQueryResult>("/icp/query", { company }),
  // 历史查询回放（分页）：ICP 页进页面先把"查过谁、查到什么"铺出来（库内留痕，不是浏览器内存）
  icpQueries: (page = 1, pageSize = 50, result = "record", search = "") =>
    get<{ items: ICPQueryHistory[]; total: number; page: number; page_size: number }>(
      `/icp/queries?page=${page}&page_size=${pageSize}&result=${result}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ items: arr(r.items), total: r.total ?? 0, page: r.page ?? page })),
  // 3 并发（独立会话）批量查询：每条请求内部拆 3 个浏览器进程并发跑
  icpQueryBatch: (companies: string[], concurrency = 3) =>
    post<{
      items: {
        company: string;
        total: number;
        no_record: boolean;
        domains: string[] | null;
        registered: number;
        error?: string;
      }[];
    }>("/icp/query-batch", { companies, concurrency }),

  // ---- 子域名枚举（C3）----
  subdomainOptions: () => get<SubdomainOptionsInfo>("/subdomain/options"),
  subdomainTasks: (limit = 50, search = "") =>
    get<{ tasks?: SubdomainTask[] }>(
      `/subdomain/tasks?limit=${limit}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ),
  subdomainTask: (id: number) => get<{ task: SubdomainTask; result_count?: number }>(`/subdomain/tasks/${id}`),
  createSubdomainTask: (input: SubdomainTaskInput) => post<SubdomainTask>("/subdomain/tasks", input),
  cancelSubdomainTask: (id: number) => post<{ canceled: boolean }>(`/subdomain/tasks/${id}/cancel`, {}),
  pauseSubdomainTask: (id: number) => post<{ paused: boolean; id: number }>(`/subdomain/tasks/${id}/pause`, {}),
  unpauseSubdomainTask: (id: number) => post<{ resumed: boolean; id: number }>(`/subdomain/tasks/${id}/unpause`, {}),
  deleteSubdomainTasks: (ids: number[]) => post<{ deleted: number }>("/subdomain/tasks/batch-delete", { ids }),
  subdomainResults: (id: number, params?: { root?: string; source?: string; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.root) sp.set("root", params.root);
    if (params?.source) sp.set("source", params.source);
    sp.set("limit", String(params?.limit ?? 2000));
    return get<{ results?: SubdomainResult[]; total?: number }>(`/subdomain/tasks/${id}/results?${sp}`);
  },
  subdomainReport: (id: number) => get<{ markdown?: string }>(`/subdomain/tasks/${id}/report`),

  // ---- Deep exploitation ----
  deepTasks: (params?: { kind?: string; limit?: number; offset?: number }) => {
    const sp = new URLSearchParams();
    if (params?.kind) sp.set("kind", params.kind);
    sp.set("limit", String(params?.limit ?? 50));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ tasks: DeepTask[]; total: number }>(`/deep/tasks?${sp}`);
  },
  deepTask: (id: number) =>
    get<{
      task: DeepTask;
      records?: ExploitRecord[];
      waf_results?: WAFBypassResult[];
      waf_summary?: Record<string, unknown>;
    }>(`/deep/tasks/${id}`),
  createDeepTask: (input: DeepTaskInput) => post<DeepTask>("/deep/tasks", input),
  cancelDeepTask: (id: number) => post<{ ok: boolean }>(`/deep/tasks/${id}/cancel`, {}),
  pauseDeepTask: (id: number) => post<{ paused: boolean; id: number }>(`/deep/tasks/${id}/pause`, {}),
  unpauseDeepTask: (id: number) => post<{ resumed: boolean; id: number }>(`/deep/tasks/${id}/unpause`, {}),
  deleteDeepTask: (id: number) => del<{ ok: boolean }>(`/deep/tasks/${id}`),
  javaChainsStatus: () => get<JavaChainsStatus>("/deep/java-chains/status"),

  webshells: (params?: { target?: string; limit?: number; offset?: number }) => {
    const sp = new URLSearchParams();
    if (params?.target) sp.set("target", params.target);
    sp.set("limit", String(params?.limit ?? 50));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ webshells: Webshell[]; total: number }>(`/deep/webshells?${sp}`);
  },
  createWebshell: (input: WebshellInput) => post<Webshell>("/deep/webshells", input),
  updateWebshell: (id: number, input: WebshellInput) => put<Webshell>(`/deep/webshells/${id}`, input),
  deleteWebshell: (id: number) => del<{ ok: boolean }>(`/deep/webshells/${id}`),
  checkWebshell: (id: number) =>
    post<{ alive: boolean; status: string; note: string }>(`/deep/webshells/${id}/check`, {}),
  execWebshell: (id: number, input: ShellExecInput) => post<ShellExecResult>(`/deep/webshells/${id}/exec`, input),
  // exec() 语境的命令编码换算：贴给 Java exec(String) / ProcessBuilder 之前问一次。
  execForm: (command: string, osKind?: string) =>
    post<ShellExecForm>("/deep/exec-form", { command, os_kind: osKind ?? "" }),
  // 签名密钥轮换后的自检与补救（G3）：自检只读；补救默认演练，真执行要显式传 dryRun=false。
  sealAudit: () => get<{ audit: SealAudit; summary: string }>("/system/seal-audit"),
  sealRemediation: (dryRun: boolean) => post<SealRemediation>("/system/seal-remediation", { dry_run: dryRun }),
  webshellInfo: (id: number, cwd?: string) =>
    get<ShellInfoResult>(`/deep/webshells/${id}/info${cwd ? `?cwd=${encodeURIComponent(cwd)}` : ""}`),
  webshellPayload: (id: number) =>
    get<{ filename: string; content: string; sha256: string; carrier: string; protocol: string }>(
      `/deep/webshells/${id}/payload`,
    ),
  rotateWebshell: (id: number) =>
    post<{ ok: boolean; key_version: number; payload?: string; filename?: string; sha256?: string }>(
      `/deep/webshells/${id}/rotate`,
      {},
    ),
  webshellFiles: (id: number, path?: string) => {
    const sp = new URLSearchParams();
    if (path !== undefined && path !== "") sp.set("path", path);
    return get<ShellFileList>(`/deep/webshells/${id}/files?${sp}`);
  },
  webshellFileRead: (id: number, path: string, offset = 0, length?: number) => {
    const sp = new URLSearchParams({ path, offset: String(offset) });
    if (length) sp.set("length", String(length));
    return get<ShellFileChunk>(`/deep/webshells/${id}/file?${sp}`);
  },
  webshellFileWrite: (id: number, input: { path: string; offset: number; start: boolean; data: string }) =>
    post<ShellFileWriteResult>(`/deep/webshells/${id}/file`, input),
  webshellFileAction: (
    id: number,
    input: { action: ShellFileAction; path: string; target?: string; recursive?: boolean; mode?: string },
  ) => post<{ ok: boolean }>(`/deep/webshells/${id}/files/action`, input),
  phpSemiPersist: (id: number, input: PHPPersistInput) =>
    post<{ result: PHPPersistResult }>(`/deep/webshells/${id}/php-persist`, input),
  webshellMemshells: (id: number) =>
    get<{ memshells: JavaMemshell[]; total: number }>(`/deep/webshells/${id}/memshells`),
  memshells: (params?: {
    webshell_id?: number;
    task_id?: number;
    status?: string;
    target?: string;
    limit?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.webshell_id) sp.set("webshell_id", String(params.webshell_id));
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    if (params?.status) sp.set("status", params.status);
    if (params?.target) sp.set("target", params.target);
    sp.set("limit", String(params?.limit ?? 100));
    return get<{ memshells: JavaMemshell[]; total: number }>(`/deep/memshells?${sp}`);
  },
  deployMemshell: (webshellId: number, input: JavaMemshellInput) =>
    post<{ memshell: JavaMemshell }>(`/deep/webshells/${webshellId}/memshells`, input),
  checkMemshell: (id: number) =>
    post<{ alive: boolean; status: string; note: string }>(`/deep/memshells/${id}/check`, {}),
  execMemshell: (id: number, input: ShellExecInput) => post<ShellExecResult>(`/deep/memshells/${id}/exec`, input),
  deleteMemshell: (id: number, force?: boolean) =>
    del<{ ok: boolean; removed: boolean; forced: boolean; note?: string; attempts?: string[] }>(
      `/deep/memshells/${id}${force ? "?force=1" : ""}`,
    ),
  // 凭据库：全局凭据视图（跨任务）
  globalCredentials: () => get<IntelligencePage>("/deep/credentials"),

  // ---- 内网两阶段：会话 / 隧道 / 范围审批 / 交接 ----
  intranetSessions: (params?: { status?: string; task_id?: number; limit?: number; offset?: number }) => {
    const sp = new URLSearchParams();
    if (params?.status) sp.set("status", params.status);
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    sp.set("limit", String(params?.limit ?? 100));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ sessions: IntranetSession[]; total: number }>(`/intranet/sessions?${sp}`);
  },
  intranetSession: (id: number) =>
    get<{ session: IntranetSession; events?: IntranetSessionEvent[] }>(`/intranet/sessions/${id}`),
  createIntranetSession: (input: IntranetSessionInput) =>
    post<{ session: IntranetSession; probe?: IntranetProbeInfo; probe_error?: string }>("/intranet/sessions", input),
  updateIntranetSession: (id: number, input: { cwd?: string; status?: string; note?: string; task_id?: number }) =>
    patch<{ session: IntranetSession }>(`/intranet/sessions/${id}`, input),
  deleteIntranetSession: (id: number) => del<{ ok: boolean }>(`/intranet/sessions/${id}`),
  intranetSessionEvents: (id: number, limit = 100) =>
    get<{ events: IntranetSessionEvent[] }>(`/intranet/sessions/${id}/events?limit=${limit}`),
  intranetSessionHeartbeat: (id: number) =>
    post<{ alive: boolean; result: IntranetExecResult; session: IntranetSession }>(
      `/intranet/sessions/${id}/heartbeat`,
      {},
    ),
  intranetSessionFailover: (id: number, webshellId?: number) =>
    post<{
      switched: boolean;
      latency_ms: number;
      session: IntranetSession;
      webshell: Webshell;
      result: IntranetExecResult;
    }>(`/intranet/sessions/${id}/failover`, { webshell_id: webshellId }),
  intranetScripts: () => get<{ scripts: IntranetScript[] }>("/intranet/scripts").then((r) => arr(r.scripts)),
  intranetScriptRuns: (sessionId: number) =>
    get<{ runs: IntranetScriptRun[] }>(`/intranet/sessions/${sessionId}/scripts`).then((r) => arr(r.runs)),
  runIntranetScript: (sessionId: number, scriptId: string) =>
    post<{ run: IntranetScriptRun }>(`/intranet/sessions/${sessionId}/scripts`, { script_id: scriptId }),
  intranetExec: (id: number, command: string, timeoutSeconds?: number, osKind?: string) =>
    post<{ result: IntranetExecResult; session: IntranetSession }>(`/intranet/sessions/${id}/exec`, {
      command,
      timeout_seconds: timeoutSeconds,
      os_kind: osKind,
    }),
  intranetUpload: (id: number, path: string, contentBase64: string) =>
    post<{ result: IntranetExecResult; session: IntranetSession }>(`/intranet/sessions/${id}/upload`, {
      path,
      content_base64: contentBase64,
    }),
  intranetDownload: (id: number, path: string, maxBytes?: number) =>
    post<{
      result: IntranetExecResult;
      size: number;
      total: number;
      truncated: boolean;
      content_base64: string;
      session: IntranetSession;
    }>(`/intranet/sessions/${id}/download`, { path, max_bytes: maxBytes }),
  intranetBatchExec: (sessionIds: number[], command: string, taskId?: number, timeoutSeconds?: number) =>
    post<{ results: IntranetBatchItem[]; total: number }>("/intranet/sessions/batch-exec", {
      session_ids: sessionIds,
      command,
      task_id: taskId,
      timeout_seconds: timeoutSeconds,
    }),

  intranetTunnels: (params?: {
    status?: string;
    task_id?: number;
    session_id?: number;
    limit?: number;
    offset?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.status) sp.set("status", params.status);
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    if (params?.session_id) sp.set("session_id", String(params.session_id));
    sp.set("limit", String(params?.limit ?? 100));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ tunnels: IntranetTunnel[]; total: number }>(`/intranet/tunnels?${sp}`);
  },
  createIntranetTunnel: (input: IntranetTunnelInput) => post<{ tunnel: IntranetTunnel }>("/intranet/tunnels", input),
  intranetTunnel: (id: number) => get<{ tunnel: IntranetTunnel }>(`/intranet/tunnels/${id}`),
  deleteIntranetTunnel: (id: number) => del<{ ok: boolean }>(`/intranet/tunnels/${id}`),
  intranetTunnelProbe: (id: number) =>
    post<{ probe?: IntranetProbeInfo; result: IntranetExecResult }>(`/intranet/tunnels/${id}/probe`, {}),
  intranetTunnelPlan: (
    id: number,
    input?: { deploy_command?: string; verify_command?: string; teardown_command?: string },
  ) => post<{ tunnel: IntranetTunnel; probe?: IntranetProbeInfo }>(`/intranet/tunnels/${id}/plan`, input ?? {}),
  intranetTunnelDeploy: (id: number, input?: { ttl_seconds?: number; timeout_seconds?: number }) =>
    post<{ tunnel: IntranetTunnel; result: IntranetExecResult }>(`/intranet/tunnels/${id}/deploy`, input ?? {}),
  intranetTunnelVerify: (id: number) =>
    post<{ tunnel: IntranetTunnel; result: IntranetExecResult }>(`/intranet/tunnels/${id}/verify`, {}),
  intranetTunnelTeardown: (id: number) => post<{ tunnel: IntranetTunnel }>(`/intranet/tunnels/${id}/teardown`, {}),

  // ---- 内网凭据台账：口令只写不读，响应里只有 has_password ----
  intranetCredentials: (params?: {
    host?: string;
    status?: string;
    task_id?: number;
    scan_task_id?: number;
    limit?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.host) sp.set("host", params.host);
    if (params?.status) sp.set("status", params.status);
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    if (params?.scan_task_id) sp.set("scan_task_id", String(params.scan_task_id));
    sp.set("limit", String(params?.limit ?? 100));
    return get<{ credentials: IntranetCredential[]; total: number }>(`/intranet/credentials?${sp}`);
  },
  registerIntranetCredential: (input: IntranetCredentialInput) =>
    post<IntranetCredential>("/intranet/credentials", input),
  intranetCredentialReuse: (credentialId: number, input?: { urls?: string[]; proxy?: string; task_id?: number }) =>
    post<{
      credential: IntranetCredential;
      targets: IntranetReuseTarget[];
      task_id: number;
      note?: string;
      reuse_id?: number;
      reuse_ledger_error?: string;
    }>("/intranet/credentials/reuse", { credential_id: credentialId, ...input }),
  intranetCredentialReuses: (params?: { credential_id?: number; limit?: number }) => {
    const sp = new URLSearchParams();
    if (params?.credential_id) sp.set("credential_id", String(params.credential_id));
    sp.set("limit", String(params?.limit ?? 50));
    return get<{ reuses: IntranetCredentialReuse[]; total: number }>(`/intranet/credential-reuses?${sp}`);
  },
  intranetCredentialReuseDetail: (id: number) =>
    get<{ reuse: IntranetCredentialReuse; attempts: IntranetCredentialReuseAttempt[] }>(
      `/intranet/credential-reuses/${id}`,
    ),
  revokeIntranetCredentialReuse: (id: number) =>
    post<{ reuse_id: number; revoked: boolean; deleted_credentials: number; reuse?: IntranetCredentialReuse }>(
      `/intranet/credential-reuses/${id}/revoke`,
      {},
    ),

  intranetScopeRequests: (params?: { status?: string; task_id?: number; limit?: number; offset?: number }) => {
    const sp = new URLSearchParams();
    if (params?.status) sp.set("status", params.status);
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    sp.set("limit", String(params?.limit ?? 100));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ requests: IntranetScopeRequest[]; total: number }>(`/intranet/scope-requests?${sp}`);
  },
  createIntranetScopeRequest: (input: IntranetScopeRequestInput) =>
    post<{ request: IntranetScopeRequest; created: boolean }>("/intranet/scope-requests", input),
  approveIntranetScopeRequest: (id: number, note = "") =>
    post<{ request: IntranetScopeRequest }>(`/intranet/scope-requests/${id}/approve`, { note }),
  rejectIntranetScopeRequest: (id: number, note = "") =>
    post<{ request: IntranetScopeRequest }>(`/intranet/scope-requests/${id}/reject`, { note }),
  intranetHandoff: (input: IntranetHandoffInput) =>
    post<{ task: Task; warnings?: string[] }>("/intranet/handoff", input),

  // ---- 落地物台账与撤离清理 ----
  intranetArtifacts: (params?: {
    task_id?: number;
    session_id?: number;
    host?: string;
    kind?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params?.task_id) sp.set("task_id", String(params.task_id));
    if (params?.session_id) sp.set("session_id", String(params.session_id));
    if (params?.host) sp.set("host", params.host);
    if (params?.kind) sp.set("kind", params.kind);
    if (params?.status) sp.set("status", params.status);
    sp.set("limit", String(params?.limit ?? 200));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ artifacts: IntranetArtifact[]; total: number }>(`/intranet/artifacts?${sp}`);
  },
  registerIntranetArtifact: (input: IntranetArtifactInput) =>
    post<{ artifact: IntranetArtifact }>("/intranet/artifacts", input),
  revokeIntranetArtifact: (id: number, sessionId?: number) =>
    post<{ artifact: IntranetArtifact; revoked: boolean; error?: string }>(`/intranet/artifacts/${id}/revoke`, {
      session_id: sessionId,
    }),
  // 撤销链路的兜底：会话已死、目标不可达时，把操作员在目标上的观察记进台账。
  // 返回的 verified 恒为 false——平台没有连上目标，报告里会单列为「人工声明」。
  manualRevokeIntranetArtifact: (id: number, note: string) =>
    post<{ artifact: IntranetArtifact; verified: boolean; already_revoked?: boolean; note: string }>(
      `/intranet/artifacts/${id}/manual-revoke`,
      { note },
    ),
  persistIntranetSession: (id: number, input: IntranetPersistInput) =>
    post<{ artifact: IntranetArtifact; deployed: boolean; reused: boolean; error?: string }>(
      `/intranet/sessions/${id}/persist`,
      input,
    ),
  evacuateIntranetTask: (input: IntranetEvacuationInput) =>
    post<{ report: IntranetEvacuationReport }>("/intranet/evacuate", input),

  // ---- Managed resources & port audit ----
  managedResources: (params?: { kind?: string; status?: string; limit?: number; offset?: number }) => {
    const sp = new URLSearchParams();
    if (params?.kind) sp.set("kind", params.kind);
    if (params?.status) sp.set("status", params.status);
    sp.set("limit", String(params?.limit ?? 100));
    sp.set("offset", String(params?.offset ?? 0));
    return get<{ resources: ManagedResource[]; total: number }>(`/managed-resources?${sp}`);
  },
  releaseManagedResource: (id: number) =>
    post<{ released: boolean; resource?: ManagedResource }>(`/managed-resources/${id}/release`, {}),
  auditLocalPorts: () => get<PortAuditResult>("/managed-resources/audit"),

  // LLM 录制（列表/详情/按任务删除）已随功能下线移除。
  // 按模型聚合本任务的 token 用量：来自常开的 llm_usage 计量账本（逐次调用精确，
  // per-agent 绑定 / 轮询 / 中断消耗都覆盖），与录制开关无关，因此保留。
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- 一键更新 ----
  // 检查以后端为准：下载是后端做的，浏览器能连 GitHub 而服务器连不上的情况很常见
  // （服务器在内网、代理只配在浏览器上），那时点更新必然失败。
  // 后端对 GitHub 的查询结果有 30 分钟缓存（未认证的 GitHub API 是 60 次/小时/IP，
  // 顶栏每次整页加载都会查一次，不缓存会很快耗光配额）。force=true 强制回源，
  // 留给用户显式点「检查更新」时用。
  getUpdateSettings: () => get<UpdateSettings>("/update/settings"),
  saveUpdateSettings: (settings: UpdateSettings) => put<UpdateSettings>("/update/settings", settings),
  checkUpdate: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  // 202 即返回，实际下载在后台跑，进度走 /api/update/stream。
  applyUpdate: () => post<{ ok: boolean; target: string }>(`/update/apply`),
  rollbackUpdate: () => post<{ ok: boolean }>(`/update/rollback`),
  // ---- 漏洞报告 ----
  reportTemplates: () => get<{ templates: ReportTemplate[] }>("/report-templates"),
  uploadReportTemplate: (name: string, file: File) => {
    const fd = new FormData();
    fd.append("name", name);
    fd.append("file", file);
    return fetch(`/api/report-templates`, { method: "POST", credentials: "same-origin", body: fd }).then(async (r) => {
      if (!r.ok) throw new Error(`上传模板失败: ${r.status} ${await r.text()}`);
      return r.json() as Promise<ReportTemplate>;
    });
  },
  deleteReportTemplate: (id: number) => del<{ deleted: boolean }>(`/report-templates/${id}`),
  // 分页：不传 size 时后端返回全量（兼容旧调用）。
  vulnReports: (params?: { page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.page !== undefined) sp.set("page", String(params.page));
    if (params?.size !== undefined) sp.set("size", String(params.size));
    const q = sp.toString();
    return get<{ reports: VulnReport[]; total?: number; page?: number; size?: number }>(
      `/vuln-reports${q ? `?${q}` : ""}`,
    );
  },
  vulnReport: (id: number) => get<VulnReport>(`/vuln-reports/${id}`),
  createVulnReport: (input: { name: string; template_id?: number | null; finding_ids: number[] }) =>
    post<VulnReport>("/vuln-reports", input),
  updateVulnReport: (
    id: number,
    input: { name?: string; template_id?: number | null; finding_ids?: number[]; status?: string },
  ) => patch<VulnReport>(`/vuln-reports/${id}`, input),
  deleteVulnReport: (id: number) => del<{ deleted: boolean }>(`/vuln-reports/${id}`),
  exportVulnReportUrl: (id: number) => `/api/vuln-reports/${id}/export`,
  batchExportVulnReports: async (ids: number[]): Promise<Blob> => {
    const r = await fetch("/api/vuln-reports/batch-export", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids }),
    });
    if (!r.ok) throw new Error(`批量下载失败: ${r.status} ${await r.text()}`);
    return r.blob();
  },
};
