"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  CopyIcon,
  DownloadIcon,
  Loader2Icon,
  ScanSearchIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { TablePagination } from "@/components/table-pagination";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import Link from "next/link";

import { api } from "@/lib/api";
import type {
  CaptchaShotItem,
  ICPQueryHistory,
  ICPQueryResult,
  ICPRecord,
  Task,
} from "@/lib/types";

// ICP 查询：企业名 → 工信部 ICP/IP/域名信息备案管理系统 → 备案记录与域名。
//
// 三态必须分开，否则会把「没有备案」误当成「查询失败」反复重试：
//   有备案   —— records 非空，域名可直接进资产台账
//   无备案   —— 接口返回空列表（no_record），属正常业务结果，不再重试
//   查询失败 —— 验证码/网络异常，可重试
//
// 单次查询 8~50 秒（滑块需要重试），批量查询串行执行并保留间隔，避免触发频控。

type RowState = "pending" | "running" | "done" | "empty" | "error";

interface Row {
  company: string;
  state: RowState;
  result?: ICPQueryResult;
  error?: string;
  fromHistory?: boolean; // 来自库内历史回放，不是本次会话刚查的
}

const STATE_META: Record<RowState, { label: string; className: string }> = {
  pending: { label: "排队中", className: "border-slate-500/30 bg-slate-500/10 text-slate-600 dark:text-slate-400" },
  running: { label: "查询中", className: "border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400" },
  done: { label: "有备案", className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400" },
  empty: { label: "无备案", className: "border-slate-500/30 bg-slate-500/10 text-slate-600 dark:text-slate-400" },
  error: { label: "失败", className: "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400" },
};

const BATCH_GAP_MS = 3000;

// 留痕来源的展示名：一眼看出这次查询是页面点的、对话工具发的，还是任务预扫自动查的。
const SOURCE_LABEL: Record<string, string> = {
  ui: "页面",
  tool: "对话工具",
  prescan: "任务预扫",
  batch: "批量",
};

// 企业名归一化：任务描述里的企业名与 ICP 输入框里的写法可能差空格/全半角括号。
function normCompany(s: string): string {
  return (s || "").replace(/\s+/g, "").replace(/（/g, "(").replace(/）/g, ")").trim();
}

// latestRecordDate 取备案记录里最新的「审核/登记时间」（工信部返回 updateRecordTime）。
// 没有记录（无备案/失败）就显示 ——，别用查询时间去冒充登记时间。
function latestRecordDate(records?: ICPRecord[] | null): string {
  let best = "";
  for (const r of records ?? []) {
    const d = (r.updateDate ?? "").trim();
    if (d && d > best) best = d;
  }
  return best ? best.slice(0, 10) : "—";
}

function splitCompanies(text: string): string[] {
  return Array.from(
    new Set(
      text
        .split(/[\n,，;；]+/)
        .map((s) => s.trim())
        .filter((s) => s.length >= 4),
    ),
  );
}

export default function ICPQueryPage() {
  const [input, setInput] = React.useState("");
  const [rows, setRows] = React.useState<Row[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [tasksByCompany, setTasksByCompany] = React.useState<Record<string, Task[]>>({});
  const cancelRef = React.useRef(false);

  // 历史回放（服务端分页，默认 50 条/页，不设总数上限）。
  // 本次会话查的仍在上面那张表里；这里单独一张「历史查询」，翻页即查库。
  const [histItems, setHistItems] = React.useState<ICPQueryHistory[]>([]);
  const [histTotal, setHistTotal] = React.useState(0);
  const [histPage, setHistPage] = React.useState(1);
  const [histPageSize, setHistPageSize] = React.useState(50);
  const [histLoading, setHistLoading] = React.useState(false);
  const [histVersion, setHistVersion] = React.useState(0);
  // 结果筛选：批量在跑时库里新增的几乎都是「无备案」，按时间倒序第一页会被刷满，
  // 所以默认只看「有备案」，需要看流水再切「全部」。
  const [histResult, setHistResult] = React.useState("record");

  // 验证码截图（滑块主图）：查询过程中求解成功/失败都留图入 PG，这里回看最近 12 张。
  const [shots, setShots] = React.useState<CaptchaShotItem[]>([]);
  const [shotTotal, setShotTotal] = React.useState(0);
  const [shotCap, setShotCap] = React.useState(10000);
  const [shotVersion, setShotVersion] = React.useState(0);

  React.useEffect(() => {
    let alive = true;
    api
      .captchaShots(12, "icp")
      .then((r) => {
        if (!alive) return;
        setShots(r.items ?? []);
        setShotTotal(r.total ?? 0);
        setShotCap(r.cap || 10000);
      })
      .catch(() => {
        // 截图拿不到不影响查询主流程
      });
    return () => {
      alive = false;
    };
  }, [shotVersion, histVersion]);

  React.useEffect(() => {
    let alive = true;
    setHistLoading(true);
    api
      .icpQueries(histPage, histPageSize, histResult)
      .then((r) => {
        if (!alive) return;
        setHistItems(r.items);
        setHistTotal(r.total);
      })
      .catch(() => {
        // 历史拿不到不影响当场查询
      })
      .finally(() => {
        if (alive) setHistLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [histPage, histPageSize, histVersion, histResult]);

  // 任务面板：页面上直接看到「这家企业有没有在跑的任务」，不必再切去任务页找。
  // 15 秒轮询一次，跑动中的状态与漏洞数是活的。
  React.useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const r = await api.tasks();
        if (!alive) return;
        const map: Record<string, Task[]> = {};
        for (const t of r.tasks) {
          const key = normCompany((t.description || "").split("|")[0]);
          if (!key) continue;
          if (!map[key]) map[key] = [];
          map[key].push(t);
        }
        for (const k of Object.keys(map)) {
          map[k].sort((a, b) => Number(b.id) - Number(a.id));
        }
        setTasksByCompany(map);
      } catch {
        // 任务列表取不到不影响查询本身
      }
    };
    void load();
    const timer = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  const companies = React.useMemo(() => splitCompanies(input), [input]);
  const stats = React.useMemo(() => {
    const s = { done: 0, empty: 0, error: 0 };
    for (const r of rows) {
      if (r.state === "done") s.done++;
      else if (r.state === "empty") s.empty++;
      else if (r.state === "error") s.error++;
    }
    return s;
  }, [rows]);

  const updateRow = (company: string, patch: Partial<Row>) => {
    setRows((prev) => prev.map((r) => (r.company === company ? { ...r, ...patch } : r)));
  };

  const run = async () => {
    if (companies.length === 0) {
      toast.error("请填写企业全称（至少 4 个字），一行一个");
      return;
    }
    cancelRef.current = false;
    setBusy(true);
    // 保留上一轮/历史里没有被本次覆盖的行，避免"一查询历史就消失"
    setRows((prev) => {
      const keep = prev.filter((r) => !companies.includes(r.company));
      const fresh = companies.map((c) => ({ company: c, state: "pending" as RowState }));
      return [...keep, ...fresh];
    });
    const failed: string[] = [];
    for (let i = 0; i < companies.length; i++) {
      const company = companies[i];
      if (cancelRef.current) {
        updateRow(company, { state: "error", error: "已取消" });
        continue;
      }
      updateRow(company, { state: "running" });
      try {
        const res = await api.icpQuery(company);
        if (res.no_record || res.total === 0) {
          updateRow(company, { state: "empty", result: res });
        } else {
          updateRow(company, { state: "done", result: res });
        }
      } catch (e) {
        failed.push(company);
        updateRow(company, { state: "error", error: (e as Error).message });
      }
      if (i < companies.length - 1) {
        await new Promise((r) => setTimeout(r, BATCH_GAP_MS));
      }
    }
    setBusy(false);
    setHistVersion((v) => v + 1); // 查完刷新历史页（库里已留痕）
    if (failed.length > 0) {
      toast.warning(`完成，其中 ${failed.length} 家查询失败，可点「重试失败」再跑一轮`);
    } else {
      toast.success("全部查询完成");
    }
  };

  const retryFailed = async () => {
    const list = rows.filter((r) => r.state === "error").map((r) => r.company);
    if (list.length === 0) return;
    setInput(list.join("\n"));
    toast.info(`已把 ${list.length} 家失败企业填入输入框，点「开始查询」重试`);
  };

  const copyDomains = async () => {
    const all = rows
      .filter((r) => r.state === "done")
      .flatMap((r) => r.result?.domains ?? [])
      .filter(Boolean);
    if (all.length === 0) {
      toast.error("还没有查到域名");
      return;
    }
    await navigator.clipboard.writeText(all.join("\n"));
    toast.success(`已复制 ${all.length} 个域名`);
  };

  // 导出 CSV：每个备案域名一行，无备案/失败的企业也各占一行，便于核对全量名单。
  // 带 UTF-8 BOM，Excel 双击打开不乱码。
  const exportCsv = () => {
    if (rows.length === 0) {
      toast.error("还没有查询结果");
      return;
    }
    const head = [
      "企业名称",
      "状态",
      "网站域名",
      "网站备案号",
      "主体备案号",
      "主办单位性质",
      "更新时间",
      "是否入资产",
    ];
    const lines: string[][] = [head];
    for (const r of rows) {
      if (r.state === "done" && r.result?.records && r.result.records.length > 0) {
        for (const rec of r.result.records) {
          lines.push([
            r.company,
            "有备案",
            rec.siteDomain || "",
            rec.siteLicense || "",
            rec.mainLicense || "",
            rec.unitNature || "",
            rec.updateDate || "",
            (r.result.registered ?? 0) > 0 ? "是" : "否",
          ]);
        }
      } else if (r.state === "empty") {
        lines.push([r.company, "无备案", "", "", "", "", "", ""]);
      } else if (r.state === "error") {
        lines.push([r.company, "查询失败", "", "", "", "", "", ""]);
      }
    }
    const esc = (v: string) => '"' + v.replace(/"/g, '""') + '"';
    const csv = "\uFEFF" + lines.map((row) => row.map(esc).join(",")).join("\r\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const d = new Date();
    const stamp =
      String(d.getFullYear()) +
      String(d.getMonth() + 1).padStart(2, "0") +
      String(d.getDate()).padStart(2, "0");
    a.href = url;
    a.download = "ICP备案查询_" + stamp + ".csv";
    a.click();
    URL.revokeObjectURL(url);
    toast.success("已导出 " + String(lines.length - 1) + " 行");
  };

  const counting = rows.some((r) => r.state === "running" || r.state === "pending");

  return (
    <div className="space-y-4 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-lg">
            <ScanSearchIcon className="size-4" /> ICP 查询
          </h1>
          <p className="text-muted-foreground text-sm">
            输入企业全称，从工信部备案系统查出它的备案记录与网站域名；命中的域名自动写入资产台账，
            可直接作为后续扫描的入口。
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={exportCsv} disabled={rows.length === 0}>
            <DownloadIcon /> 导出 CSV
          </Button>
          <Button variant="outline" size="sm" onClick={() => void copyDomains()} disabled={stats.done === 0}>
            <CopyIcon /> 复制域名
          </Button>
          {stats.error > 0 && !busy ? (
            <Button variant="outline" size="sm" onClick={() => void retryFailed()}>
              <AlertTriangleIcon /> 重试失败（{stats.error}）
            </Button>
          ) : null}
          {busy ? (
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                cancelRef.current = true;
              }}
            >
              停止
            </Button>
          ) : null}
        </div>
      </div>

      <div className="rounded-md border border-sky-500/30 bg-sky-500/5 p-3 text-xs">
        <div className="mb-1 font-medium">查询前先看三条</div>
        <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
          <li>
            走的是<strong>工信部公共查询</strong>，单家耗时 8~50 秒（滑块验证需要重试），批量会逐家串行、留 3 秒间隔。
          </li>
          <li>
            <strong>「无备案」是正常结果</strong>，不是查询失败：说明该企业在工信部没有备案记录，不会重试。
          </li>
          <li>查询到的域名会自动登记到资产台账，仅用于已授权范围内的资产测绘。</li>
        </ul>
      </div>

      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_320px]">
        <div className="space-y-2">
          <Textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={"企业全称，一行一个（或用逗号分隔）\n例如：\n浙江亚太药业股份有限公司\n绍兴市智仁科技有限公司"}
            className="min-h-[132px] font-mono text-xs"
            disabled={busy}
          />
          <div className="flex items-center justify-between">
            <span className="text-muted-foreground text-xs">
              识别到 {companies.length} 家企业{companies.length > 10 ? "（建议单批不超过 10 家）" : ""}
            </span>
            <Button size="sm" onClick={() => void run()} disabled={busy || companies.length === 0}>
              {busy ? <Loader2Icon className="animate-spin" /> : <ScanSearchIcon />}
              {busy ? "查询中…" : "开始查询"}
            </Button>
          </div>
        </div>

        <div className="space-y-2 rounded-md border p-3">
          <div className="font-medium text-sm">本轮统计</div>
          <div className="grid grid-cols-3 gap-2 text-center text-xs">
            <div className="rounded bg-emerald-500/10 p-2">
              <div className="font-semibold text-emerald-600 text-lg dark:text-emerald-400">{stats.done}</div>
              <div className="text-muted-foreground">有备案</div>
            </div>
            <div className="rounded bg-slate-500/10 p-2">
              <div className="font-semibold text-lg text-slate-600 dark:text-slate-400">{stats.empty}</div>
              <div className="text-muted-foreground">无备案</div>
            </div>
            <div className="rounded bg-red-500/10 p-2">
              <div className="font-semibold text-lg text-red-600 dark:text-red-400">{stats.error}</div>
              <div className="text-muted-foreground">失败</div>
            </div>
          </div>
          {counting ? (
            <div className="flex items-center gap-2 text-muted-foreground text-xs">
              <Loader2Icon className="size-3 animate-spin" /> 正在逐家查询，可随时停止
            </div>
          ) : null}
        </div>
      </div>

      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>企业名称</TableHead>
            <TableHead className="w-24">状态</TableHead>
            <TableHead>域名</TableHead>
            <TableHead>备案号</TableHead>
            <TableHead className="w-28">入资产</TableHead>
            <TableHead className="w-32">任务</TableHead>
            <TableHead className="w-20">详情</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.length === 0 ? (
            <TableRow>
              <TableCell colSpan={7} className="py-8 text-center text-muted-foreground text-sm">
                还没有查询记录。填企业全称后点「开始查询」。
              </TableCell>
            </TableRow>
          ) : (
            rows.map((r) => {
              const meta = STATE_META[r.state];
              const domains = r.result?.domains ?? [];
              const licenses = Array.from(new Set((r.result?.records ?? []).map((x) => x.mainLicense).filter(Boolean)));
              return (
                <React.Fragment key={r.company}>
                  <TableRow>
                    <TableCell className="font-medium">{r.company}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={meta.className}>
                        {r.state === "running" ? <Loader2Icon className="mr-1 size-3 animate-spin" /> : null}
                        {meta.label}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {domains.length > 0 ? domains.join(", ") : r.state === "empty" ? "—" : ""}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{licenses.length > 0 ? licenses.join(", ") : "—"}</TableCell>
                    <TableCell className="text-xs">
                      {r.result && r.result.registered > 0 ? (
                        <span className="flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                          <CheckCircle2Icon className="size-3" /> {r.result.registered} 个
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="text-xs">
                      {(() => {
                        // 输入名与工信部返回的规范名都可能与任务描述里的写法不同，两个键都试
                        const altKey = r.result?.company ? normCompany(r.result.company) : "";
                        const list =
                          tasksByCompany[normCompany(r.company)] ??
                          (altKey ? tasksByCompany[altKey] : undefined) ??
                          [];
                        if (list.length === 0) {
                          return <span className="text-muted-foreground">—</span>;
                        }
                        const t = list[0];
                        const f = t.findings ?? { critical: 0, high: 0, medium: 0, low: 0 };
                        const nf = (f.critical ?? 0) + (f.high ?? 0) + (f.medium ?? 0) + (f.low ?? 0);
                        const live = t.status === "running" || t.status === "created" || t.status === "queued";
                        const label = t.paused ? "已暂停" : live ? "运行中" : t.status === "failed" ? "失败" : "已完成";
                        const cls = live && !t.paused
                          ? "border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400"
                          : t.paused
                            ? "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400"
                            : t.status === "failed"
                              ? "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400"
                              : "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400";
                        return (
                          <div className="flex flex-col gap-1">
                            <span className="flex items-center gap-1">
                              <Badge variant="outline" className={cls}>
                                {live && !t.paused ? <Loader2Icon className="mr-1 size-3 animate-spin" /> : null}
                                {label}
                              </Badge>
                              {list.length > 1 ? <span className="text-muted-foreground">×{list.length}</span> : null}
                            </span>
                            <Link
                              href={`/function/tasks/detail?id=${encodeURIComponent(t.id)}`}
                              className="text-primary hover:underline"
                            >
                              #{t.id}
                              {nf > 0 ? ` · 漏洞 ${nf}` : ""}
                            </Link>
                          </div>
                        );
                      })()}
                    </TableCell>
                    <TableCell>
                      {r.state === "error" ? (
                        <span className="text-red-600 text-xs dark:text-red-400" title={r.error}>
                          看原因
                        </span>
                      ) : r.result && r.result.records && r.result.records.length > 0 ? (
                        <button
                          type="button"
                          className="text-primary text-xs hover:underline"
                          onClick={() => setExpanded(expanded === r.company ? null : r.company)}
                        >
                          {expanded === r.company ? "收起" : `展开 ${r.result.records.length} 条`}
                        </button>
                      ) : (
                        <span className="text-muted-foreground text-xs">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                  {r.state === "error" ? (
                    <TableRow>
                      <TableCell colSpan={7} className="bg-red-500/5 text-red-600 text-xs dark:text-red-400">
                        <span className="flex items-center gap-1">
                          <XCircleIcon className="size-3" /> {r.error}
                        </span>
                      </TableCell>
                    </TableRow>
                  ) : null}
                  {expanded === r.company && r.result?.records && r.result.records.length > 0 ? (
                    <TableRow>
                      <TableCell colSpan={7} className="bg-muted/30 p-0">
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>网站域名</TableHead>
                              <TableHead>网站备案号</TableHead>
                              <TableHead>主体备案号</TableHead>
                              <TableHead>主办单位性质</TableHead>
                              <TableHead>更新时间</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {r.result.records.map((rec, idx) => (
                              <TableRow key={`${r.company}-${idx}`}>
                                <TableCell className="font-mono text-xs">{rec.siteDomain || "—"}</TableCell>
                                <TableCell className="font-mono text-xs">{rec.siteLicense || "—"}</TableCell>
                                <TableCell className="font-mono text-xs">{rec.mainLicense || "—"}</TableCell>
                                <TableCell className="text-xs">{rec.unitNature || "—"}</TableCell>
                                <TableCell className="text-xs">{rec.updateDate || "—"}</TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </TableCell>
                    </TableRow>
                  ) : null}
                </React.Fragment>
              );
            })
          )}
        </TableBody>
      </Table>

      {rows.some((r) => r.state === "empty") ? (
        <p className="text-muted-foreground text-xs">
          注：标记「无备案」的企业，是工信部公共查询明确返回了空列表——这是确定结论，不是查询失败，
          换时间重查也不会有结果。
        </p>
      ) : null}

      <div className="rounded-md border">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2">
          <div className="flex items-center gap-2">
            <div className="font-medium text-sm">历史查询（共 {histTotal} 家）</div>
            <Select
              value={histResult}
              onValueChange={(v) => {
                setHistResult(v);
                setHistPage(1);
              }}
            >
              <SelectTrigger className="h-7 w-28">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="record">有备案</SelectItem>
                <SelectItem value="no_record">无备案</SelectItem>
                <SelectItem value="error">查询失败</SelectItem>
                <SelectItem value="all">全部</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="text-muted-foreground text-xs">每页 {histPageSize} 条 · 按「查询时间」倒序（最新查过的在最上）</div>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>企业</TableHead>
              <TableHead className="w-24">结果</TableHead>
              <TableHead>域名</TableHead>
              <TableHead className="w-32">最新登记时间</TableHead>
              <TableHead className="w-36">查询时间（精卫）</TableHead>
              <TableHead className="w-20">来源</TableHead>
              <TableHead className="w-20">入资产</TableHead>
              <TableHead className="w-32">任务</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {histLoading ? (
              <TableRow>
                <TableCell colSpan={8} className="py-6 text-center text-muted-foreground text-sm">
                  <Loader2Icon className="mr-1 inline size-3 animate-spin" /> 加载历史…
                </TableCell>
              </TableRow>
            ) : histItems.length === 0 ? (
              <TableRow>
                <TableCell colSpan={8} className="py-6 text-center text-muted-foreground text-sm">
                  还没有历史查询记录。
                </TableCell>
              </TableRow>
            ) : (
              histItems.map((h) => {
                const failed = Boolean(h.error);
                const empty = !failed && ((h.no_record ?? false) || (h.total ?? 0) === 0);
                const cls = failed
                  ? "border-red-500/30 bg-red-500/10 text-red-600 dark:text-red-400"
                  : empty
                    ? "border-slate-500/30 bg-slate-500/10 text-slate-600 dark:text-slate-400"
                    : "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400";
                const list = tasksByCompany[normCompany(h.company)] ?? [];
                const first = list[0];
                const f = first?.findings ?? { critical: 0, high: 0, medium: 0, low: 0 };
                const nf = (f.critical ?? 0) + (f.high ?? 0) + (f.medium ?? 0) + (f.low ?? 0);
                return (
                  <TableRow key={h.id}>
                    <TableCell className="font-medium">{h.company}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={cls}>
                        {failed ? "失败" : empty ? "无备案" : "有备案"}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {(h.domains ?? []).length > 0 ? (h.domains ?? []).join(", ") : "—"}
                    </TableCell>
                    <TableCell className="text-xs">
                      {latestRecordDate(h.records)}
                    </TableCell>
                    <TableCell className="text-xs">
                      {(h.created_at ?? "").replace("T", " ").slice(0, 16)}
                    </TableCell>
                    <TableCell className="text-xs">
                      {SOURCE_LABEL[h.source ?? ""] ?? "—"}
                      {h.task_id ? <span className="text-muted-foreground"> #{h.task_id}</span> : null}
                    </TableCell>
                    <TableCell className="text-xs">{h.registered ?? 0}</TableCell>
                    <TableCell className="text-xs">
                      {first ? (
                        <Link
                          href={`/function/tasks/detail?id=${encodeURIComponent(first.id)}`}
                          className="text-primary hover:underline"
                        >
                          #{first.id}
                          {nf > 0 ? ` · 漏洞 ${nf}` : ""}
                        </Link>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
        <div className="px-3 py-2">
          <TablePagination
            page={histPage}
            pageSize={histPageSize}
            total={histTotal}
            onPageChange={setHistPage}
            onPageSizeChange={(s) => {
              setHistPageSize(s);
              setHistPage(1);
            }}
          />
        </div>
      </div>

      <div className="rounded-md border">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <div className="font-medium text-sm">验证码截图</div>
            <span className="text-muted-foreground text-xs">
              库内 {shotTotal} 张 · 上限 {shotCap} 张（超出按时间覆盖最旧）
            </span>
          </div>
          <Button size="sm" variant="outline" onClick={() => setShotVersion((v) => v + 1)}>
            刷新
          </Button>
        </div>
        {shots.length === 0 ? (
          <div className="px-3 py-6 text-center text-muted-foreground text-sm">
            还没有截图——查询过程中滑块求解成功或失败都会自动留图，入库存档而不是写到本机临时目录。
          </div>
        ) : (
          <div className="grid grid-cols-2 gap-3 p-3 sm:grid-cols-3 lg:grid-cols-4">
            {shots.map((sh) => (
              <a
                key={sh.id}
                href={api.captchaShotUrl(sh.id)}
                target="_blank"
                rel="noreferrer"
                className="rounded border p-1.5 transition-colors hover:border-primary/50"
              >
                <img
                  src={api.captchaShotUrl(sh.id)}
                  alt={`验证码截图 ${sh.id}`}
                  className="h-24 w-full rounded bg-black/5 object-contain"
                />
                <div className="mt-1 truncate text-xs">{sh.company || "—"}</div>
                <div className="text-muted-foreground text-[11px]">
                  {sh.kind === "fail" ? "求解失败" : `拖拽 ${sh.distance}px`} · 第 {sh.attempt || 1} 次 ·{" "}
                  {(sh.created_at ?? "").replace("T", " ").slice(5, 16)}
                </div>
              </a>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
