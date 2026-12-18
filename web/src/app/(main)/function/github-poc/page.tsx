"use client";

import * as React from "react";
import { ExternalLinkIcon, Loader2Icon, SearchIcon, StarIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { http } from "@/lib/api";

type Item = {
  full_name: string;
  html_url: string;
  description: string;
  stargazers_count: number;
  language: string;
  updated_at: string;
  cves: string[];
};
type Result = { query: string; total_count: number; items: Item[] };

const SUGGESTIONS = ["CVE-2026-127507", "Oracle XDB RCE", "用友 NC PoC", "帆软 FineReport RCE"];

export default function GitHubPoCPage() {
  const [q, setQ] = React.useState("");
  const [limit, setLimit] = React.useState(10);
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [res, setRes] = React.useState<Result | null>(null);

  const run = React.useCallback(async (query: string, n: number) => {
    if (!query.trim()) return;
    setBusy(true);
    setErr("");
    try {
      const r = await http<Result>(`/github-poc?q=${encodeURIComponent(query.trim())}&limit=${n}`);
      setRes(r);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
      setRes(null);
    } finally {
      setBusy(false);
    }
  }, []);

  return (
    <div className="space-y-4 p-6">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">GitHub PoC 检索</CardTitle>
          <CardDescription>
            按需检索 GitHub 上公开的 PoC / EXP 仓库（按 star 排序），不定时拉取情报、不入库、不自动验证。
            渗透任务中的 LLM 也可通过 search_github_poc 工具按 CVE 或产品名检索。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void run(q, limit);
            }}
          >
            <Input
              className="flex-1"
              placeholder="输入 CVE 编号或产品/组件关键词，如 CVE-2026-127507"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            <Input
              className="w-20"
              type="number"
              min={1}
              max={30}
              value={limit}
              onChange={(e) => setLimit(Number(e.target.value) || 10)}
            />
            <Button type="submit" disabled={busy || !q.trim()}>
              {busy ? <Loader2Icon className="mr-1 h-4 w-4 animate-spin" /> : <SearchIcon className="mr-1 h-4 w-4" />}
              检索
            </Button>
          </form>
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span>常用检索：</span>
            {SUGGESTIONS.map((s) => (
              <button
                key={s}
                type="button"
                className="rounded border px-2 py-0.5 hover:bg-accent"
                onClick={() => {
                  setQ(s);
                  void run(s, limit);
                }}
              >
                {s}
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

      {err && <div className="rounded border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">{err}</div>}

      {res && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="text-base">
              检索结果：{res.total_count} 个仓库（显示 {res.items.length}）
            </CardTitle>
            <Badge variant="outline">{res.query}</Badge>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>仓库</TableHead>
                  <TableHead>CVE</TableHead>
                  <TableHead>星标</TableHead>
                  <TableHead>语言</TableHead>
                  <TableHead>描述</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {res.items.map((it) => (
                  <TableRow key={it.full_name}>
                    <TableCell className="font-medium">{it.full_name}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {(it.cves || []).map((c) => (
                          <Badge key={c} variant="secondary">{c}</Badge>
                        ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      <span className="inline-flex items-center gap-1">
                        <StarIcon className="h-3.5 w-3.5" />
                        {it.stargazers_count}
                      </span>
                    </TableCell>
                    <TableCell>{it.language || "-"}</TableCell>
                    <TableCell className="max-w-md truncate text-muted-foreground" title={it.description}>
                      {it.description || "-"}
                    </TableCell>
                    <TableCell>
                      <a href={it.html_url} target="_blank" rel="noreferrer">
                        <Button size="sm" variant="ghost">
                          <ExternalLinkIcon className="h-4 w-4" />
                        </Button>
                      </a>
                    </TableCell>
                  </TableRow>
                ))}
                {res.items.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={6} className="text-center text-sm text-muted-foreground">
                      没有匹配的仓库
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
