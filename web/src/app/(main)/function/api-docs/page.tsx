"use client";

import * as React from "react";

import {
  BookOpenIcon,
  CheckCircle2Icon,
  CopyIcon,
  KeyRoundIcon,
  SearchIcon,
  ShieldAlertIcon,
  TerminalIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

// ─────────────────────────────────────────────────────────────────────────────
// 精卫 API 文档
//
// 只收录「外部调用方真正会用到」的稳定接口。精卫内部共 400+ 个路由，其中大部分是
// 前端 UI 的内部端点（会话状态、布局偏好、编辑器草稿等），对外暴露既不稳定也没意义。
//
// 文档里的每个字段都对着后端实现核过：认证走 Cookie `jingwei_token`（不是 header），
// 分页参数名各接口不统一（assets 用 offset，findings 用 page），照实写。
// ─────────────────────────────────────────────────────────────────────────────

const METHOD_TONE: Record<string, string> = {
  GET: "bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300",
  POST: "bg-blue-100 text-blue-700 dark:bg-blue-950 dark:text-blue-300",
  PATCH: "bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300",
  DELETE: "bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300",
};

interface Param {
  name: string;
  type: string;
  required?: boolean;
  desc: string;
}

interface Endpoint {
  id: string;
  method: "GET" | "POST" | "PATCH" | "DELETE";
  path: string;
  summary: string;
  params?: Param[];
  returns: string;
  curl?: string;
  note?: string;
}

interface Section {
  id: string;
  title: string;
  intro?: string;
  endpoints: Endpoint[];
}

const SECTIONS: Section[] = [
  {
    id: "auth",
    title: "认证",
    intro:
      "精卫的 API 有两层门：HTTP Basic Auth 是入口闸，登录后的会话 token 才是身份。两层都要带，缺一个都会返回 401。",
    endpoints: [
      {
        id: "auth-login",
        method: "POST",
        path: "/api/auth/login",
        summary: "用账号密码换取会话 token",
        params: [
          { name: "username", type: "string", required: true, desc: "登录账号" },
          { name: "password", type: "string", required: true, desc: "登录密码" },
        ],
        returns: `{ "ok": true, "token": "eyJhbGci...", "expires_in": 86400 }`,
        curl: `curl -X POST 'http://HOST:9790/api/auth/login' \\
  -u 'BASIC_USER:BASIC_PASS' \\
  -H 'Content-Type: application/json' \\
  -d '{"username":"USER","password":"PASS"}'`,
        note: "token 默认有效期 24 小时。拿到后放进 Cookie `jingwei_token=<token>`，后续所有请求都要带。",
      },
      {
        id: "auth-status",
        method: "GET",
        path: "/api/auth/status",
        summary: "检查当前会话是否有效",
        returns: `当前登录用户信息；未登录返回 401`,
      },
      {
        id: "health",
        method: "GET",
        path: "/api/health",
        summary: "健康检查（不需要登录）",
        returns: `{ "ok": true, "service": "jingwei", "version": "2.3.1", "time": {...} }`,
        curl: `curl 'http://HOST:9790/api/health'`,
        note: "唯一不需要认证的接口，可用于探活与版本确认。",
      },
    ],
  },
  {
    id: "tasks",
    title: "渗透任务",
    intro: "任务是精卫的核心工作单元：一个任务 = 一次授权范围内的自主渗透。",
    endpoints: [
      {
        id: "tasks-list",
        method: "GET",
        path: "/api/tasks",
        summary: "列出全部任务",
        returns: `任务数组，每项含 id / name / status / goal / description / tokens / findings 统计等`,
        note: "任务列表来自内存管理器，反映实时状态（含排队与暂停）。任务很多时响应较大（描述与目标已截断到 120 字符）。",
      },
      {
        id: "tasks-create",
        method: "POST",
        path: "/api/tasks",
        summary: "创建渗透任务",
        params: [
          { name: "description", type: "string", required: true, desc: "任务描述（授权范围与目标说明）" },
          { name: "goal", type: "string", desc: "任务目标" },
          { name: "name", type: "string", desc: "任务名称，省略则为「未命名任务」" },
          {
            name: "scope_granularity",
            type: "string",
            required: true,
            desc: "授权粒度，必填：ip_port（严格按清单 host:port）或 by_ip（按 IP 授权全部端口）",
          },
          { name: "company_ids", type: "int[]", desc: "关联企业范围，并快照关联这些企业当前的资产" },
          { name: "timeout_seconds", type: "int", desc: "任务级超时秒数，0 或省略 = 不限时" },
          { name: "max_rounds", type: "int", desc: "规划轮数上限，0 或省略 = 不限" },
          { name: "max_input_tokens", type: "int64", desc: "累计输入 token 上限，0 或省略 = 不限" },
          { name: "llm_profile_ids", type: "int[]", desc: "有序任务级 LLM 配置链，第一项初始生效" },
          { name: "seed_first_intent", type: "bool", desc: "创建时直接下发种子意图，省掉首轮 planner" },
          { name: "coverage_enabled", type: "bool", desc: "资产覆盖度功能，默认开" },
        ],
        returns: `创建后的任务对象（含 id）`,
        curl: `curl -X POST 'http://HOST:9790/api/tasks' \\
  -u 'BASIC_USER:BASIC_PASS' -H 'Cookie: jingwei_token=TOKEN' \\
  -H 'Content-Type: application/json' \\
  -d '{"description":"对 example.com 做授权渗透","goal":"找出高危漏洞",
       "scope_granularity":"ip_port"}'`,
        note: "scope_granularity 是必填项，缺省不会回退——授权口径错了等于授权本身错了。",
      },
      {
        id: "tasks-get",
        method: "GET",
        path: "/api/tasks/{id}",
        summary: "获取单个任务详情",
        returns: `任务对象，含完整 description / goal / 进度 / token 消耗 / 发现统计`,
      },
      {
        id: "tasks-control",
        method: "POST",
        path: "/api/tasks/{id}/control",
        summary: "暂停 / 恢复单个任务",
        params: [{ name: "action", type: "string", required: true, desc: "pause 或 resume" }],
        returns: `{ "id": "...", "status": "paused", "paused": true }`,
      },
      {
        id: "tasks-control-batch",
        method: "POST",
        path: "/api/tasks/control/batch",
        summary: "批量暂停 / 恢复任务",
        params: [
          { name: "task_ids", type: "string[]", required: true, desc: "任务 ID 列表，单次 1–100 个" },
          { name: "action", type: "string", required: true, desc: "pause 或 resume" },
        ],
        returns: `{ "items": [{ "id": "...", "ok": true, "status": "running" }] }`,
        note: "逐条返回结果，部分失败不影响其余任务。",
      },
      {
        id: "tasks-findings",
        method: "GET",
        path: "/api/tasks/{id}/coverage",
        summary: "任务资产覆盖度",
        returns: `已测 / 未测资产统计`,
      },
    ],
  },
  {
    id: "assets",
    title: "资产",
    intro: "资产是精卫的测绘结果：根域名、IP、子域名、应用、服务。列表与导出共用同一套筛选条件。",
    endpoints: [
      {
        id: "assets-filter",
        method: "GET",
        path: "/api/assets/filter",
        summary: "结构化筛选资产（推荐）",
        params: [
          { name: "q", type: "string", desc: "关键词，匹配域名/IP/URL/标题/服务名/应用名/ICP/包名/C段/方法" },
          { name: "type", type: "string", desc: "root_domain / ip / subdomain / app / service" },
          { name: "company_id", type: "int", desc: "归属企业" },
          { name: "task_id", type: "int", desc: "归属任务" },
          { name: "value_tier", type: "string", desc: "价值分级" },
          { name: "status_class", type: "string", desc: "状态码区间：2xx / 3xx / 4xx / 5xx" },
          { name: "port", type: "int", desc: "端口精确匹配" },
          { name: "tech", type: "string", desc: "技术栈包含（忽略大小写）" },
          { name: "service_type", type: "string", desc: "服务类型精确匹配" },
          { name: "honeypot", type: "string", desc: "only（只看蜜罐）/ exclude（排除蜜罐）" },
          { name: "has_finding", type: "1|true", desc: "只看已绑定漏洞的资产" },
          { name: "sort", type: "string", desc: "last_seen（默认）/ value / findings / id" },
          { name: "limit", type: "int", desc: "每页条数，默认 50" },
          { name: "offset", type: "int", desc: "偏移量，默认 0" },
        ],
        returns: `{ "count": 50, "total": 114199, "assets": [...], "has_more": true }`,
        curl: `curl 'http://HOST:9790/api/assets/filter?q=66nao&type=service&limit=20' \\
  -u 'BASIC_USER:BASIC_PASS' -H 'Cookie: jingwei_token=TOKEN'`,
        note: "每条资产带 company_name（归属单位）与 finding_count（已绑定漏洞数）。",
      },
      {
        id: "assets-facets",
        method: "GET",
        path: "/api/assets/filter/facets",
        summary: "筛选器可选值与计数",
        returns: `{ "types": [...], "value_tiers": [...], "service_types": [...], "technologies": [...], "status_classes": [...] }`,
        note: "用于渲染筛选下拉框。技术栈与服务类型各取 Top 30。",
      },
      {
        id: "assets-export",
        method: "GET",
        path: "/api/assets/export",
        summary: "按筛选条件导出资产",
        params: [
          { name: "（同上 filter 的全部参数）", type: "-", desc: "与 /api/assets/filter 完全一致" },
          { name: "format", type: "string", desc: "csv（默认）或 json" },
          { name: "ids", type: "int[]", desc: "逗号分隔的资产 ID，指定后只导出这些" },
          { name: "limit", type: "int", desc: "导出行数上限，硬顶 50000" },
        ],
        returns: `CSV（带 UTF-8 BOM，Excel 可直接打开）或 JSON`,
        curl: `curl 'http://HOST:9790/api/assets/export?type=service&format=csv' \\
  -u 'BASIC_USER:BASIC_PASS' -H 'Cookie: jingwei_token=TOKEN' -o assets.csv`,
        note: "CSV 共 31 列，含「归属单位」「漏洞数」「关联任务」。超出上限时每行末尾会注明「结果共 N 条，本次仅导出前 M 条」。",
      },
      {
        id: "assets-counts",
        method: "GET",
        path: "/api/assets/counts",
        summary: "各类型资产数量",
        params: [{ name: "task_id", type: "int", desc: "限定某个任务" }],
        returns: `{ "root_domain": 123, "ip": 456, ... }`,
      },
      {
        id: "assets-list",
        method: "GET",
        path: "/api/assets",
        summary: "按类型分页列资产（简版）",
        params: [
          { name: "type", type: "string", desc: "资产类型" },
          { name: "limit", type: "int", desc: "每页条数" },
          { name: "offset", type: "int", desc: "偏移量" },
          { name: "company_id", type: "int", desc: "归属企业" },
          { name: "task_id", type: "int", desc: "归属任务" },
          { name: "dsl", type: "string", desc: "DSL 搜索表达式（需了解语法）" },
        ],
        returns: `{ "count": n, "total": N, "assets": [...] }`,
        note: "需要多维筛选时用 /api/assets/filter，不必学 DSL 语法。",
      },
    ],
  },
  {
    id: "companies",
    title: "企业",
    intro: "企业是资产的归属单位：什么资产属于哪家单位。",
    endpoints: [
      {
        id: "companies-list",
        method: "GET",
        path: "/api/companies",
        summary: "列出全部企业",
        returns: `企业数组，每项含 id / name / logo / asset_count / scope（资产范围规则）`,
      },
      {
        id: "companies-get",
        method: "GET",
        path: "/api/companies/{id}",
        summary: "获取单个企业详情",
        returns: `企业对象及其资产范围规则`,
      },
    ],
  },
  {
    id: "findings",
    title: "发现（漏洞）",
    intro: "发现是渗透与漏扫的产出。注意分页参数名与资产不同：这里用 page（从 1 起），不是 offset。",
    endpoints: [
      {
        id: "findings-list",
        method: "GET",
        path: "/api/exploration/findings",
        summary: "分页查询漏洞",
        params: [
          { name: "page", type: "int", desc: "页码，从 1 起，默认 1" },
          { name: "limit", type: "int", desc: "每页条数，默认 20，上限 200" },
          { name: "severity", type: "string", desc: "critical / high / medium / low / info" },
          { name: "status", type: "string", desc: "pending / confirmed / fixed 等" },
          { name: "vulnclass", type: "string", desc: "漏洞类别（如 logic-session_fixation）" },
          { name: "task_id", type: "int", desc: "按渗透任务筛选" },
          { name: "scan_task_id", type: "int", desc: "按漏扫任务筛选" },
          { name: "q", type: "string", desc: "关键词" },
          { name: "sort", type: "string", desc: "排序字段" },
          { name: "asset_scope", type: "string", desc: "按资产范围筛选" },
        ],
        returns: `{ "items": [...], "total": 1578, "page": 1, "page_size": 20 }`,
        curl: `curl 'http://HOST:9790/api/exploration/findings?severity=critical&page=1&limit=50' \\
  -u 'BASIC_USER:BASIC_PASS' -H 'Cookie: jingwei_token=TOKEN'`,
        note: "不带 page 也不带 limit 时返回裸数组（最多 500 条），这是给仪表盘汇总用的兼容行为。要分页就一定要传 page 或 limit。",
      },
      {
        id: "findings-get",
        method: "GET",
        path: "/api/exploration/findings/{id}",
        summary: "获取单条漏洞详情",
        returns: `漏洞对象，含证据、原始请求响应、关联资产、复核结论`,
      },
      {
        id: "findings-export",
        method: "GET",
        path: "/api/exploration/findings/export",
        summary: "导出漏洞清单",
        params: [{ name: "（同 findings 列表的筛选参数）", type: "-", desc: "severity / status / vulnclass 等" }],
        returns: `导出文件（CSV）`,
      },
      {
        id: "finding-cases",
        method: "GET",
        path: "/api/exploration/finding-cases",
        summary: "去重归并后的漏洞案例",
        returns: `案例数组。同一缺陷在多个资产上复现会归并成一个案例`,
        note: "出报告建议用这个：已去重，不会把同一个漏洞重复计数。",
      },
      {
        id: "findings-stats",
        method: "GET",
        path: "/api/exploration/findings/stats",
        summary: "漏洞统计",
        returns: `按严重度 / 状态 / 类别的聚合计数`,
      },
      {
        id: "findings-asset-tree",
        method: "GET",
        path: "/api/exploration/findings/asset-tree",
        summary: "按资产组织的漏洞树",
        params: [{ name: "（同 findings 列表的筛选参数）", type: "-", desc: "用于限定范围" }],
        returns: `资产树结构，每个节点带其下的漏洞`,
      },
    ],
  },
  {
    id: "scans",
    title: "自动化漏扫",
    intro: "不消耗 LLM 的 POC 漏扫与资产测绘。mode=recon 即资产测绘（只做端口/服务探测，不跑 POC）。",
    endpoints: [
      {
        id: "scans-list",
        method: "GET",
        path: "/api/scans",
        summary: "分页查询漏扫任务",
        params: [
          { name: "limit", type: "int", desc: "每页条数，上限 200，默认 50" },
          { name: "offset", type: "int", desc: "偏移量，默认 0" },
          { name: "status", type: "string", desc: "queued / running / paused / done / failed / canceled / blocked" },
          { name: "q", type: "string", desc: "关键词，匹配任务名或目标" },
        ],
        returns: `{ "scans": [...], "total": 2649 }`,
        note: "只列顶层任务；子任务（parent_id>0）是执行明细，不在列表里。",
      },
      {
        id: "scans-create",
        method: "POST",
        path: "/api/scans",
        summary: "创建漏扫 / 测绘任务",
        params: [
          { name: "targets", type: "string[]", required: true, desc: "目标清单：IP / CIDR / 域名 / URL" },
          { name: "name", type: "string", desc: "任务名" },
          {
            name: "mode",
            type: "string",
            desc: "auto（指纹自动匹配）/ selected（专项）/ full（全量）/ recon（资产测绘）",
          },
          { name: "ports", type: "string", desc: "端口范围" },
          { name: "min_severity", type: "string", desc: "最低收录严重度，默认 medium" },
          { name: "fingerprint", type: "bool", desc: "是否做 Web 指纹识别" },
          { name: "create_findings", type: "bool", desc: "命中是否生成发现" },
          { name: "concurrency", type: "int", desc: "任务内并发" },
          { name: "timeout_seconds", type: "int", desc: "超时秒数" },
        ],
        returns: `创建后的任务对象`,
        curl: `curl -X POST 'http://HOST:9790/api/scans' \\
  -u 'BASIC_USER:BASIC_PASS' -H 'Cookie: jingwei_token=TOKEN' \\
  -H 'Content-Type: application/json' \\
  -d '{"name":"测绘","targets":["1.2.3.0/24"],"mode":"recon"}'`,
        note: "目标数不设上限，每个目标会拆成独立子任务排队，实际并发由服务端 scan_concurrency_limit 控制。",
      },
      {
        id: "scans-get",
        method: "GET",
        path: "/api/scans/{id}",
        summary: "获取漏扫任务详情",
        returns: `任务对象，含分片进度聚合`,
      },
      {
        id: "scans-results",
        method: "GET",
        path: "/api/scans/{id}/results",
        summary: "获取漏扫命中结果",
        returns: `{ "results": [...] }`,
      },
      {
        id: "scans-control-batch",
        method: "POST",
        path: "/api/scans/control/batch",
        summary: "批量暂停 / 恢复漏扫任务",
        params: [
          { name: "ids", type: "int[]", required: true, desc: "任务 ID 列表，单次上限 5000" },
          { name: "action", type: "string", required: true, desc: "pause 或 unpause" },
        ],
        returns: `{ "action": "unpause", "changed": 386, "items": [...], "total": 386 }`,
      },
    ],
  },
  {
    id: "recon",
    title: "ICP 与子域名",
    endpoints: [
      {
        id: "icp-query",
        method: "POST",
        path: "/api/icp/query",
        summary: "ICP 备案查询",
        params: [{ name: "company", type: "string", required: true, desc: "企业名称或域名" }],
        returns: `{ "company": "...", "total": 3, "no_record": false, "domains": [...], "registered": n, "records": [...] }`,
        curl: `curl -X POST 'http://HOST:9790/api/icp/query' \\
  -u 'BASIC_USER:BASIC_PASS' -H 'Cookie: jingwei_token=TOKEN' \\
  -H 'Content-Type: application/json' -d '{"company":"浙江某某科技有限公司"}'`,
        note: "no_record=true 表示「确认无备案」，与查询失败（502）要区分开。查到的域名会自动登记为资产。",
      },
      {
        id: "subdomain-create",
        method: "POST",
        path: "/api/subdomain/tasks",
        summary: "创建子域名枚举任务",
        params: [
          { name: "targets", type: "string[]", required: true, desc: "根域名清单（example.com 或 www.example.com）" },
          { name: "name", type: "string", desc: "任务名" },
          { name: "options", type: "object", desc: "枚举选项（字典、公开源、端口、超时等）" },
        ],
        returns: `创建后的任务对象`,
      },
      {
        id: "subdomain-list",
        method: "GET",
        path: "/api/subdomain/tasks",
        summary: "列出子域名枚举任务",
        params: [
          { name: "limit", type: "int", desc: "每页条数" },
          { name: "search", type: "string", desc: "关键词" },
        ],
        returns: `{ "tasks": [...] }`,
      },
      {
        id: "subdomain-results",
        method: "GET",
        path: "/api/subdomain/tasks/{id}/results",
        summary: "获取枚举结果",
        params: [
          { name: "root", type: "string", desc: "按根域名筛选" },
          { name: "source", type: "string", desc: "按来源筛选" },
          { name: "limit", type: "int", desc: "条数上限" },
        ],
        returns: `子域名结果列表`,
      },
    ],
  },
  {
    id: "deep",
    title: "深度利用",
    endpoints: [
      {
        id: "deep-list",
        method: "GET",
        path: "/api/deep/tasks",
        summary: "列出深度利用任务",
        returns: `任务数组。kind 取值：logic_probe / sqli_probe / xss_probe / exploit / verify / waf_bypass / webshell_inject`,
      },
      {
        id: "deep-create",
        method: "POST",
        path: "/api/deep/tasks",
        summary: "创建深度利用任务",
        params: [
          { name: "kind", type: "string", required: true, desc: "任务类型" },
          { name: "target", type: "string", required: true, desc: "目标" },
          { name: "params", type: "object", desc: "任务参数" },
        ],
        returns: `创建后的任务对象`,
      },
      {
        id: "deep-get",
        method: "GET",
        path: "/api/deep/tasks/{id}",
        summary: "获取深度任务详情",
        returns: `任务对象，含 stage / progress / summary / log`,
      },
      {
        id: "deep-unpause",
        method: "POST",
        path: "/api/deep/tasks/{id}/unpause",
        summary: "恢复已暂停的深度任务",
        returns: `{ "id": 4695, "resumed": true }`,
      },
    ],
  },
];

function CodeBlock({ code }: { code: string }) {
  const copy = () => {
    void navigator.clipboard?.writeText(code);
    toast.success("已复制");
  };
  return (
    <div className="group relative">
      <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs leading-relaxed">
        <code>{code}</code>
      </pre>
      <Button
        variant="ghost"
        size="icon"
        className="absolute top-1 right-1 size-7 opacity-0 transition-opacity group-hover:opacity-100"
        onClick={copy}
        aria-label="复制代码"
      >
        <CopyIcon className="size-3.5" />
      </Button>
    </div>
  );
}

function EndpointCard({ ep }: { ep: Endpoint }) {
  return (
    <Card className="p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={cn(
            "rounded px-1.5 py-0.5 font-mono font-semibold text-[10px] leading-none",
            METHOD_TONE[ep.method] ?? "bg-muted text-muted-foreground",
          )}
        >
          {ep.method}
        </span>
        <code className="font-medium font-mono text-sm">{ep.path}</code>
      </div>
      <p className="mt-2 text-muted-foreground text-sm">{ep.summary}</p>

      {ep.params && ep.params.length > 0 && (
        <div className="mt-3">
          <p className="mb-1.5 font-medium text-xs">请求参数</p>
          <div className="overflow-x-auto rounded-md border">
            <table className="w-full text-xs">
              <thead className="bg-muted/50">
                <tr>
                  <th className="px-2.5 py-1.5 text-left font-medium">参数</th>
                  <th className="px-2.5 py-1.5 text-left font-medium">类型</th>
                  <th className="px-2.5 py-1.5 text-left font-medium">说明</th>
                </tr>
              </thead>
              <tbody>
                {ep.params.map((p) => (
                  <tr key={p.name} className="border-t">
                    <td className="whitespace-nowrap px-2.5 py-1.5 font-mono">
                      {p.name}
                      {p.required ? <span className="ml-1 text-red-500">*</span> : null}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-muted-foreground">{p.type}</td>
                    <td className="px-2.5 py-1.5">{p.desc}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="mt-3">
        <p className="mb-1.5 font-medium text-xs">返回</p>
        <CodeBlock code={ep.returns} />
      </div>

      {ep.curl && (
        <div className="mt-3">
          <p className="mb-1.5 flex items-center gap-1 font-medium text-xs">
            <TerminalIcon className="size-3" /> 示例
          </p>
          <CodeBlock code={ep.curl} />
        </div>
      )}

      {ep.note && (
        <p className="mt-3 rounded-md bg-muted/60 px-3 py-2 text-muted-foreground text-xs">
          <span className="font-medium text-foreground">注意：</span>
          {ep.note}
        </p>
      )}
    </Card>
  );
}

export default function ApiDocsPage() {
  const [keyword, setKeyword] = React.useState("");
  const [active, setActive] = React.useState(SECTIONS[0].id);

  const kw = keyword.trim().toLowerCase();
  const filtered = React.useMemo(() => {
    if (!kw) return SECTIONS;
    return SECTIONS.map((sec) => ({
      ...sec,
      endpoints: sec.endpoints.filter(
        (e) =>
          e.path.toLowerCase().includes(kw) ||
          e.summary.toLowerCase().includes(kw) ||
          (e.params ?? []).some((p) => p.name.toLowerCase().includes(kw) || p.desc.toLowerCase().includes(kw)),
      ),
    })).filter((sec) => sec.endpoints.length > 0);
  }, [kw]);

  const total = React.useMemo(() => SECTIONS.reduce((n, s) => n + s.endpoints.length, 0), []);

  return (
    <div className="flex min-h-0 flex-1 gap-6">
      {/* 左侧目录 */}
      <aside className="hidden w-52 shrink-0 lg:block">
        <div className="sticky top-4">
          <div className="mb-2 flex items-center gap-1.5 font-semibold text-muted-foreground text-xs">
            <BookOpenIcon className="size-3.5" /> 目录
          </div>
          <nav className="space-y-0.5">
            {SECTIONS.map((sec) => (
              <a
                key={sec.id}
                href={`#${sec.id}`}
                onClick={() => setActive(sec.id)}
                className={cn(
                  "block rounded px-2 py-1.5 text-sm transition-colors",
                  active === sec.id ? "bg-muted font-medium" : "text-muted-foreground hover:bg-muted/50",
                )}
              >
                {sec.title}
                <span className="ml-1 text-muted-foreground text-xs">{sec.endpoints.length}</span>
              </a>
            ))}
          </nav>
        </div>
      </aside>

      {/* 正文 */}
      <div className="min-w-0 flex-1 space-y-6">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-semibold text-xl tracking-tight">精卫 API 文档</h1>
            <Badge variant="secondary">{total} 个接口</Badge>
          </div>
          <p className="mt-1 text-muted-foreground text-sm">
            通过 HTTP 调用精卫的渗透、测绘与漏洞数据能力。所有接口以 JSON 交互，基础路径{" "}
            <code className="font-mono">/api</code>。
          </p>
        </div>

        {/* 认证说明 */}
        <Card className="border-amber-200 bg-amber-50/50 p-4 dark:border-amber-900 dark:bg-amber-950/20">
          <div className="flex items-start gap-2">
            <KeyRoundIcon className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div className="min-w-0 flex-1">
              <p className="font-medium text-sm">认证：两层，缺一不可</p>
              <ol className="mt-2 list-decimal space-y-1 pl-4 text-muted-foreground text-xs">
                <li>
                  <span className="font-medium text-foreground">HTTP Basic Auth</span>：每个请求带{" "}
                  <code className="font-mono">Authorization: Basic base64(user:pass)</code>
                </li>
                <li>
                  <span className="font-medium text-foreground">会话 token</span>：先调{" "}
                  <code className="font-mono">POST /api/auth/login</code> 拿到 token，之后每个请求带 Cookie{" "}
                  <code className="font-mono">jingwei_token=&lt;token&gt;</code>
                </li>
              </ol>
              <p className="mt-2 flex items-start gap-1 text-muted-foreground text-xs">
                <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" />
                token 走 Cookie 而不是 Authorization 头——这是精卫的实现约定，用 header 传会一直 401。
              </p>
            </div>
          </div>
        </Card>

        {/* 错误码 */}
        <Card className="p-4">
          <p className="font-medium text-sm">错误码</p>
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-xs">
              <tbody>
                {[
                  ["401", "未认证：Basic Auth 缺失/错误，或 token 无效、过期、被吊销"],
                  ["400", '请求参数错误，响应体 {"error": "具体原因"}'],
                  ["403", "无权限"],
                  ["404", "资源不存在"],
                  ["500", "服务端错误，响应体带具体原因"],
                  ["502", "上游依赖失败（如 ICP 备案查询失败）"],
                  ["503", "数据库不可用"],
                ].map(([code, desc]) => (
                  <tr key={code} className="border-t first:border-t-0">
                    <td className="w-16 px-2 py-1.5 font-medium font-mono">{code}</td>
                    <td className="px-2 py-1.5 text-muted-foreground">{desc}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 text-muted-foreground text-xs">
            错误响应体统一为 <code className="font-mono">{`{"error": "..."}`}</code>。
          </p>
        </Card>

        {/* 搜索 */}
        <div className="relative max-w-md">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            placeholder="搜接口路径、说明或参数名"
            className="h-8 pl-7"
          />
        </div>

        {filtered.length === 0 ? (
          <p className="py-10 text-center text-muted-foreground text-sm">没有匹配「{keyword}」的接口</p>
        ) : (
          filtered.map((sec) => (
            <section key={sec.id} id={sec.id} className="scroll-mt-4 space-y-3">
              <div className="flex items-center gap-2">
                <h2 className="font-semibold text-base">{sec.title}</h2>
                <Badge variant="outline">{sec.endpoints.length}</Badge>
              </div>
              {sec.intro ? <p className="text-muted-foreground text-sm">{sec.intro}</p> : null}
              {sec.endpoints.map((ep) => (
                <EndpointCard key={ep.id} ep={ep} />
              ))}
            </section>
          ))
        )}

        <Card className="p-4">
          <p className="flex items-center gap-1.5 font-medium text-sm">
            <CheckCircle2Icon className="size-4 text-emerald-600" /> 关于接口范围
          </p>
          <p className="mt-1.5 text-muted-foreground text-xs">
            精卫内部共有 400+ 个路由，本文档只收录对外稳定、调用方真正会用到的核心接口。前端 UI
            的内部端点（会话状态、布局偏好、编辑器草稿等）不在此列，也不保证兼容性。
          </p>
        </Card>
      </div>
    </div>
  );
}
