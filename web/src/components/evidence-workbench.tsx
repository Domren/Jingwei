"use client";

import * as React from "react";

import { ExternalLinkIcon, LinkIcon, Loader2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { EvidenceCandidateItem, Finding, FindingParamSource } from "@/lib/types";

// 核验台：一条漏洞交出去之前，操作员要能一眼回答三个问题——
//   1) POC 里每个参数是从哪儿来的（哪个页面 / 哪个脚本片段）；
//   2) 哪些参数其实没有出处（模型推断），复核时优先核对；
//   3) 本任务窗口内还有哪些同接口的请求没进证据链，能不能就地绑上。
// 三栏各答一个，不混在一起：混在一起就会「有来源」和「没来源」看起来一样可信。

function fmtTime(ts?: number) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString("zh-CN");
}

function sourceLabel(src: string) {
  switch (src) {
    case "form":
      return "表单";
    case "json":
      return "JSON 响应";
    case "js":
      return "JS 脚本";
    case "path":
      return "路径段";
    case "query":
      return "查询串";
    case "cookie":
      return "Cookie";
    case "header":
      return "请求头";
    default:
      return src || "—";
  }
}

function ParamRow({ ps }: { ps: FindingParamSource }) {
  return (
    <div className="rounded border p-2 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono font-medium">{ps.name}</span>
        <Badge variant="outline">{sourceLabel(ps.source)}</Badge>
        {ps.value ? (
          <span className="truncate text-muted-foreground" title={ps.value}>
            = {ps.value}
          </span>
        ) : null}
      </div>
      {ps.source === "js" && ps.js_file ? (
        <div className="mt-1 space-y-1">
          <a
            href={ps.js_file}
            className="inline-flex items-center gap-1 break-all text-primary underline-offset-2 hover:underline"
            target="_blank"
            rel="noreferrer"
          >
            <ExternalLinkIcon className="h-3 w-3 shrink-0" />
            {ps.js_file}
          </a>
          {ps.snippet ? (
            <pre className="overflow-x-auto rounded bg-muted p-1.5 font-mono text-[11px] leading-relaxed">
              {ps.snippet}
            </pre>
          ) : (
            <p className="text-[11px] text-muted-foreground">没有命中片段：复核时要自己在这份脚本里找。</p>
          )}
        </div>
      ) : (
        <div className="mt-1 break-all text-[11px] text-muted-foreground">
          {ps.url || "—"}
          {ps.detail ? ` · ${ps.detail}` : ""}
        </div>
      )}
    </div>
  );
}

function matchLabel(match: string) {
  switch (match) {
    case "exact":
      return "方法与路径一致";
    case "prefix":
      return "路径同前缀";
    default:
      return "URL 子串";
  }
}

export function EvidenceWorkbench({
  finding,
  contextTask,
  onBound,
}: {
  finding: Finding;
  contextTask?: string;
  onBound?: () => void;
}) {
  const [candidates, setCandidates] = React.useState<EvidenceCandidateItem[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [binding, setBinding] = React.useState<string>("");
  const [note, setNote] = React.useState("");
  const [target, setTarget] = React.useState("");
  const id = finding.finding_id || finding.id;

  const params = finding.reproduction?.param_sources ?? [];
  const sourced = params.filter((p) => !p.inferred);
  const inferred = params.filter((p) => p.inferred);

  const load = React.useCallback(async () => {
    if (!id) return;
    setLoading(true);
    try {
      const r = await api.findingCandidates(id, contextTask);
      setCandidates(r.candidates ?? []);
      setTarget(r.target ?? "");
      setNote(r.note ?? "");
    } catch (e) {
      toast.error("反查候选请求失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [contextTask, id]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const bind = React.useCallback(
    async (c: EvidenceCandidateItem) => {
      if (!id) return;
      setBinding(c.id);
      try {
        await api.bindFindingTraffic(id, [{ traffic_id: c.id, role: "proof", note: "核验台就地绑定（操作员确认）" }]);
        toast.success("已绑定为证明证据");
        await load();
        onBound?.();
      } catch (e) {
        toast.error("绑定失败：" + (e as Error).message);
      } finally {
        setBinding("");
      }
    },
    [id, load, onBound],
  );

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2 space-y-0">
        <div>
          <CardTitle className="text-sm">核验台</CardTitle>
          <p className="mt-1 text-xs text-muted-foreground">
            POC 参数出处 → 无来源项 → 本任务窗口内未进证据链的请求。绑定动作由人点，平台不替人下结论。
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          {loading ? (
            <Loader2Icon className="mr-1 h-3.5 w-3.5 animate-spin" />
          ) : (
            <RefreshCwIcon className="mr-1 h-3.5 w-3.5" />
          )}
          反查候选
        </Button>
      </CardHeader>
      <CardContent>
        <div className="grid gap-4 lg:grid-cols-3">
          {/* 栏一：有出处的参数 */}
          <div className="space-y-2">
            <div className="text-xs font-medium">
              参数来源 <span className="text-muted-foreground">（{sourced.length}）</span>
            </div>
            {sourced.length === 0 ? (
              <p className="rounded border border-dashed p-3 text-xs text-muted-foreground">
                这条漏洞没有登记参数来源。带参数的 POC 必须逐个登记出处，否则复核只能靠人猜。
              </p>
            ) : (
              <div className="space-y-2">
                {sourced.map((ps, i) => (
                  <ParamRow key={`${ps.name}:${i}`} ps={ps} />
                ))}
              </div>
            )}
          </div>

          {/* 栏二：无来源（模型推断）项，单列 */}
          <div className="space-y-2">
            <div className="text-xs font-medium">
              推断来源 <span className="text-muted-foreground">（{inferred.length}）</span>
            </div>
            {inferred.length === 0 ? (
              <p className="rounded border border-dashed p-3 text-xs text-muted-foreground">
                没有推断项：每个参数都给得出出处。
              </p>
            ) : (
              <div className="space-y-2">
                {inferred.map((ps, i) => (
                  <div
                    key={`${ps.name}:${i}`}
                    className="rounded border border-amber-500/40 bg-amber-500/5 p-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-medium">{ps.name}</span>
                      {ps.value ? <span className="text-muted-foreground">= {ps.value}</span> : null}
                      <Badge variant="outline">无来源（模型推断）</Badge>
                    </div>
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      {ps.inferred_reason || "未说明理由——这类参数复核时优先核对，报告里也会单列。"}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 栏三：未绑定候选请求 */}
          <div className="space-y-2">
            <div className="text-xs font-medium">
              未绑定候选 <span className="text-muted-foreground">（{candidates.length}）</span>
            </div>
            {target ? <p className="break-all text-[11px] text-muted-foreground">反查目标：{target}</p> : null}
            {candidates.length === 0 ? (
              <p className="rounded border border-dashed p-3 text-xs text-muted-foreground">
                {note || "本任务窗口内没有同接口的未绑定请求。若整条证据链都空，说明这条结论缺证明报文。"}
              </p>
            ) : (
              <div className="space-y-2">
                {candidates.map((c) => (
                  <div key={c.id} className="rounded border p-2 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="secondary">{c.method}</Badge>
                      <Badge variant="outline">{matchLabel(c.match)}</Badge>
                      {c.source === "buffer" ? <Badge variant="outline">任务窗口</Badge> : null}
                      <span className="text-muted-foreground">{c.status ?? "—"}</span>
                      <span className="text-muted-foreground">{fmtTime(c.ts)}</span>
                    </div>
                    <div className="mt-1 break-all font-mono text-[11px]">{c.url}</div>
                    <div className="mt-1 flex items-center justify-between gap-2">
                      <span className="text-[11px] text-muted-foreground">
                        {c.req_len ?? 0}B ↩ {c.resp_len ?? 0}B
                      </span>
                      <Button size="sm" variant="outline" disabled={binding === c.id} onClick={() => void bind(c)}>
                        {binding === c.id ? (
                          <Loader2Icon className="mr-1 h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <LinkIcon className="mr-1 h-3.5 w-3.5" />
                        )}
                        绑定为证据
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
