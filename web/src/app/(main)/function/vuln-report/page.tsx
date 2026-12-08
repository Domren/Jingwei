"use client";

import * as React from "react";

import {
  DownloadIcon,
  FilePlus2Icon,
  FileTextIcon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api } from "@/lib/api";
import type { Finding, ReportTemplate, VulnReport } from "@/lib/types";

const SEV: Record<string, { label: string; className: string }> = {
  critical: { label: "严重", className: "border-red-500/30 bg-red-500/10 text-red-500" },
  high: { label: "高危", className: "border-orange-500/30 bg-orange-500/10 text-orange-500" },
  medium: { label: "中危", className: "border-amber-500/30 bg-amber-500/10 text-amber-600" },
  low: { label: "低危", className: "border-sky-500/30 bg-sky-500/10 text-sky-600" },
};

const PAGE_SIZE = 20;

export default function VulnReportPage() {
  const [reports, setReports] = React.useState<VulnReport[]>([]);
  const [templates, setTemplates] = React.useState<ReportTemplate[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [creating, setCreating] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [editing, setEditing] = React.useState<VulnReport | null>(null);
  const [draftIDs, setDraftIDs] = React.useState<number[]>([]);
  // R22：报告页选漏洞时的实用筛选——严重度 + 关键字（名称/类型/ID）
  const [pickSev, setPickSev] = React.useState("all");
  const [pickQuery, setPickQuery] = React.useState("");
  const [draftTemplate, setDraftTemplate] = React.useState<string>("");
  const [saving, setSaving] = React.useState(false);
  const [uploadOpen, setUploadOpen] = React.useState(false);
  const [tplName, setTplName] = React.useState("");
  const [tplFile, setTplFile] = React.useState<File | null>(null);
  const [selected, setSelected] = React.useState<number[]>([]);
  const [batchBusy, setBatchBusy] = React.useState(false);
  // 分页：报告多了以后整页铺开既慢又难找，按 20 份一页翻。
  const [page, setPage] = React.useState(1);
  // R22：报告列表筛选——名称/企业关键字 + 模板 + 只看自动汇总
  const [repQuery, setRepQuery] = React.useState("");
  const [repTpl, setRepTpl] = React.useState("all");
  const [repAutoOnly, setRepAutoOnly] = React.useState(false);
  const [total, setTotal] = React.useState(0);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [r, t, f] = await Promise.all([
        api.vulnReports({ page, size: PAGE_SIZE }),
        api.reportTemplates(),
        api.findings(),
      ]);
      const list = r.reports ?? [];
      setReports(list);
      setTotal(r.total ?? list.length);
      // 翻页时保留已选：批量导出常常跨页挑。
      setTemplates(t.templates ?? []);
      setFindings(f ?? []);
      // 当前页被删空时回退一页，避免停在空白页。
      if (list.length === 0 && page > 1) {
        setPage((p) => Math.max(1, p - 1));
      }
    } catch (e) {
      toast.error("加载失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [page]);

  React.useEffect(() => {
    void load();
  }, [load]);

  // 从发现页带参跳转过来时预选（?create=1&ids=1,2,3&name=xxx）：只跑一次。
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const q = new URLSearchParams(window.location.search);
    const ids = (q.get("ids") ?? "")
      .split(",")
      .map((x) => Number(x))
      .filter((x) => x > 0);
    if (ids.length > 0 || q.get("create") === "1") {
      setNewName(q.get("name") ?? "");
      setCreating(true);
      setDraftIDs(ids);
    }
  }, []);

  const openEdit = (rep: VulnReport) => {
    setEditing(rep);
    setDraftIDs([...(rep.finding_ids ?? [])]);
    setDraftTemplate(rep.template_id ? String(rep.template_id) : "");
  };

  const doCreate = async () => {
    if (!newName.trim()) {
      toast.error("请填写报告名称");
      return;
    }
    setSaving(true);
    try {
      const rep = await api.createVulnReport({
        name: newName.trim(),
        template_id: draftTemplate ? Number(draftTemplate) : null,
        finding_ids: draftIDs,
      });
      toast.success("报告已创建");
      setCreating(false);
      setNewName("");
      await load();
      openEdit(rep);
    } catch (e) {
      toast.error("创建失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const doSave = async () => {
    if (!editing) return;
    setSaving(true);
    try {
      await api.updateVulnReport(editing.id, {
        finding_ids: draftIDs,
        template_id: draftTemplate ? Number(draftTemplate) : null,
      });
      toast.success("已保存");
      await load();
      setEditing(null);
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const doDelete = async (id: number) => {
    if (!window.confirm("确认删除这份漏洞报告？")) return;
    try {
      await api.deleteVulnReport(id);
      setSelected((prev) => prev.filter((x) => x !== id));
      toast.success("已删除");
      await load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  };

  const doExport = (id: number) => {
    window.location.href = api.exportVulnReportUrl(id);
  };

  const toggleSelected = (id: number) => {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const doBatchExport = async () => {
    if (selected.length === 0) return;
    setBatchBusy(true);
    try {
      const blob = await api.batchExportVulnReports(selected);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `漏洞报告-批量-${new Date().toISOString().slice(0, 10)}.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(`已打包下载 ${selected.length} 份报告`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBatchBusy(false);
    }
  };

  const toggleFinding = (id: number) => {
    setDraftIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const doUploadTemplate = async () => {
    if (!tplFile) {
      toast.error("请选择 DOCX 文件");
      return;
    }
    setSaving(true);
    try {
      await api.uploadReportTemplate(tplName.trim() || tplFile.name, tplFile);
      toast.success("模板已上传");
      setUploadOpen(false);
      setTplName("");
      setTplFile(null);
      await load();
    } catch (e) {
      toast.error("上传失败：" + (e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const doDeleteTemplate = async (id: number) => {
    if (!window.confirm("确认删除该模板？")) return;
    try {
      await api.deleteReportTemplate(id);
      toast.success("已删除");
      await load();
    } catch (e) {
      toast.error("删除失败：" + (e as Error).message);
    }
  };

  const filteredFindings = React.useMemo(() => {
    const q = pickQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (pickSev !== "all" && (f.severity ?? "") !== pickSev) return false;
      if (!q) return true;
      const hay = [f.name, f.vulnclass, String(f.id)].filter(Boolean).join(" ").toLowerCase();
      return hay.includes(q);
    });
  }, [findings, pickSev, pickQuery]);

  const filteredReports = React.useMemo(() => {
    const q = repQuery.trim().toLowerCase();
    return reports.filter((r) => {
      if (repAutoOnly && !(r.name ?? "").includes("自动汇总")) return false;
      if (repTpl === "none" && r.template_id != null) return false;
      if (repTpl !== "all" && repTpl !== "none" && String(r.template_id ?? "") !== repTpl) return false;
      if (!q) return true;
      return (r.name ?? "").toLowerCase().includes(q);
    });
  }, [reports, repQuery, repTpl, repAutoOnly]);

  return (
    <div className="mx-auto w-full max-w-6xl space-y-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold">
            <FileTextIcon className="size-6" /> 漏洞报告
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            将「发现」里的漏洞汇总成正式报告，按指定 DOCX 模板生成可交付文档。
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className="size-4" /> 刷新
          </Button>
          <Button
            variant="outline"
            onClick={() => void doBatchExport()}
            disabled={selected.length === 0 || batchBusy}
          >
            {batchBusy ? <Loader2Icon className="size-4 animate-spin" /> : <DownloadIcon className="size-4" />}
            批量下载{selected.length > 0 ? `（${selected.length}）` : ""}
          </Button>
          <Button variant="outline" onClick={() => setUploadOpen(true)}>
            <UploadIcon className="size-4" /> 上传模板
          </Button>
          <Button onClick={() => { setNewName(""); setDraftIDs([]); setCreating(true); }}>
            <PlusIcon className="size-4" /> 新建报告
          </Button>
        </div>
      </div>

      {/* R22：报告列表筛选——名称/企业关键字、模板、只看自动汇总 */}
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={repQuery}
          onChange={(e) => {
            setRepQuery(e.target.value);
            setPage(1);
          }}
          placeholder="搜报告名 / 企业名"
          className="h-8 w-64"
        />
        <Select
          value={repTpl}
          onValueChange={(v) => {
            setRepTpl(v);
            setPage(1);
          }}
        >
          <SelectTrigger className="h-8 w-40">
            <SelectValue placeholder="模板" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部模板</SelectItem>
            <SelectItem value="none">未套模板</SelectItem>
            {templates.map((t) => (
              <SelectItem key={t.id} value={String(t.id)}>
                {t.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <label className="flex items-center gap-1.5 text-sm">
          <input
            type="checkbox"
            className="size-4"
            checked={repAutoOnly}
            onChange={(e) => {
              setRepAutoOnly(e.target.checked);
              setPage(1);
            }}
          />
          只看自动汇总
        </label>
        <span className="text-muted-foreground text-xs">
          筛出 {filteredReports.length} / {reports.length}（本页）
        </span>
      </div>

      <div className="rounded-lg border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-10">
                <input
                  type="checkbox"
                  aria-label="全选报告"
                  className="size-4"
                  checked={filteredReports.length > 0 && selected.length === filteredReports.length}
                  onChange={(e) =>
                    setSelected(e.target.checked ? filteredReports.map((rep) => rep.id) : [])
                  }
                />
              </TableHead>
              <TableHead>报告名称</TableHead>
              <TableHead>漏洞数</TableHead>
              <TableHead>模板</TableHead>
              <TableHead>更新时间</TableHead>
              <TableHead className="text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filteredReports.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="text-center text-sm text-muted-foreground">
                  {reports.length === 0
                    ? "暂无报告。可以从「发现」页选择漏洞导出，或点「新建报告」。"
                    : `没有符合筛选的报告（共产 ${reports.length} 份，清空筛选可看到全部）`}
                </TableCell>
              </TableRow>
            )}
            {filteredReports.map((rep) => {
              const tpl = templates.find((t) => t.id === rep.template_id);
              return (
                <TableRow key={rep.id}>
                  <TableCell>
                    <input
                      type="checkbox"
                      aria-label={`选择 ${rep.name}`}
                      className="size-4"
                      checked={selected.includes(rep.id)}
                      onChange={() => toggleSelected(rep.id)}
                    />
                  </TableCell>
                  <TableCell className="font-medium">{rep.name}</TableCell>
                  <TableCell>
                    <Badge variant="secondary">{(rep.finding_ids ?? []).length}</Badge>
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {tpl?.name ?? "内置默认模板"}
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {new Date(rep.updated_at).toLocaleString("zh-CN")}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex justify-end gap-1">
                      <Button size="sm" variant="ghost" onClick={() => openEdit(rep)}>
                        编辑
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => doExport(rep.id)}>
                        <DownloadIcon className="size-4" /> 导出
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => void doDelete(rep.id)}>
                        <Trash2Icon className="size-4" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {/* 分页条：20 份一页，翻页保留已选（批量导出常跨页挑）。 */}
        <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-muted-foreground text-xs">
          <span>
            共 {total} 份报告
            {selected.length > 0 ? ` · 已选 ${selected.length} 份` : ""}
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={page <= 1 || loading}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              上一页
            </Button>
            <span className="tabular-nums">
              {page}/{Math.max(1, Math.ceil(total / PAGE_SIZE))}
            </span>
            <Button
              variant="outline"
              size="sm"
              disabled={page >= Math.max(1, Math.ceil(total / PAGE_SIZE)) || loading}
              onClick={() => setPage((p) => p + 1)}
            >
              下一页
            </Button>
          </div>
        </div>
      </div>

      {/* 新建报告 */}
      <Dialog open={creating} onOpenChange={setCreating}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>新建漏洞报告</DialogTitle>
            <DialogDescription>填写名称，稍后可在编辑里勾选要纳入的漏洞与模板。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div className="space-y-1">
              <Label>报告名称</Label>
              <Input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="例如：XX 系统渗透测试报告" />
            </div>
            {draftIDs.length > 0 && (
              <p className="text-sm text-muted-foreground">已从「发现」带入 {draftIDs.length} 条漏洞。</p>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreating(false)}>取消</Button>
            <Button onClick={() => void doCreate()} disabled={saving}>
              {saving && <Loader2Icon className="mr-2 size-4 animate-spin" />} 创建
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 编辑报告：勾选漏洞 + 选模板 */}
      <Dialog open={!!editing} onOpenChange={(v) => !v && setEditing(null)}>
        <DialogContent className="max-h-[85vh] max-w-3xl overflow-hidden">
          <DialogHeader>
            <DialogTitle>编辑漏洞报告 · {editing?.name}</DialogTitle>
            <DialogDescription>勾选要纳入的发现，选择模板后保存，即可导出为 Word 文档。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div className="space-y-1">
              <Label>报告模板</Label>
              <Select value={draftTemplate} onValueChange={setDraftTemplate}>
                <SelectTrigger>
                  <SelectValue placeholder="使用内置默认模板" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="">内置默认模板</SelectItem>
                  {templates.filter((t) => !t.builtin).map((t) => (
                    <SelectItem key={t.id} value={String(t.id)}>{t.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {/* R22：选漏洞筛选——严重度 + 关键字，作用于下面的列表与「全选」 */}
            <div className="flex items-center gap-2">
              <Select value={pickSev} onValueChange={setPickSev}>
                <SelectTrigger className="h-8 w-28">
                  <SelectValue placeholder="严重度" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部等级</SelectItem>
                  <SelectItem value="critical">严重</SelectItem>
                  <SelectItem value="high">高危</SelectItem>
                  <SelectItem value="medium">中危</SelectItem>
                  <SelectItem value="low">低危</SelectItem>
                </SelectContent>
              </Select>
              <Input
                value={pickQuery}
                onChange={(e) => setPickQuery(e.target.value)}
                placeholder="搜名称 / 类型 / #ID"
                className="h-8 flex-1"
              />
              <span className="shrink-0 text-muted-foreground text-xs">
                筛出 {filteredFindings.length} / {findings.length}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <Label>纳入的漏洞（已选 {draftIDs.length}）</Label>
              <div className="flex gap-2">
                <Button size="sm" variant="ghost" onClick={() => setDraftIDs(filteredFindings.map((f) => Number(f.finding_id ?? f.id)).filter((n) => n > 0))}>
                  全选
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setDraftIDs([])}>
                  清空
                </Button>
              </div>
            </div>
            <div className="max-h-[45vh] space-y-1 overflow-y-auto rounded-md border p-2">
              {filteredFindings.length === 0 && (
                <p className="p-3 text-sm text-muted-foreground">暂无发现。先在「发现」页产生漏洞后再来汇总。</p>
              )}
              {filteredFindings.map((f) => {
                const meta = SEV[f.severity] ?? SEV.medium;
                const checked = draftIDs.includes(Number(f.finding_id ?? f.id));
                return (
                  <label
                    key={f.id}
                    className="flex cursor-pointer items-center gap-3 rounded-md px-2 py-1.5 hover:bg-muted/50"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleFinding(Number(f.finding_id ?? f.id))}
                      className="size-4"
                    />
                    <Badge className={meta.className} variant="outline">{meta.label}</Badge>
                    <span className="flex-1 truncate text-sm">{f.name || f.vulnclass || `#${f.id}`}</span>
                    <span className="text-xs text-muted-foreground">#{f.id}</span>
                  </label>
                );
              })}
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditing(null)}>取消</Button>
            <Button onClick={() => void doSave()} disabled={saving}>
              {saving && <Loader2Icon className="mr-2 size-4 animate-spin" />} 保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 上传模板 */}
      <Dialog open={uploadOpen} onOpenChange={setUploadOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>上传报告模板</DialogTitle>
            <DialogDescription>
              模板必须保留强制结构占位：总结表的 XX漏洞 / XXX，详情标题 2.1 XX漏洞 / 2.2 XX漏洞，
              小节 2.1.1 漏洞描述 / 2.1.2 漏洞验证 / 2.1.3 修复建议，以及验证步骤占位 POC；缺项会被拒绝。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div className="space-y-1">
              <Label>模板名称</Label>
              <Input value={tplName} onChange={(e) => setTplName(e.target.value)} placeholder="例如：客户 A 专用模板" />
            </div>
            <div className="space-y-1">
              <Label>DOCX 文件</Label>
              <Input type="file" accept=".docx" onChange={(e) => setTplFile(e.target.files?.[0] ?? null)} />
            </div>
            <div className="rounded-md bg-muted/50 p-2 text-xs text-muted-foreground">
              已有内置模板（{templates.filter((t) => t.builtin).length} 个）不可删除，用户模板可随时删除。
            </div>
            {templates.filter((t) => !t.builtin).map((t) => (
              <div key={t.id} className="flex items-center justify-between rounded-md border p-2 text-sm">
                <span>{t.name} <span className="text-muted-foreground">({(t.size / 1024).toFixed(0)} KB)</span></span>
                <Button size="sm" variant="ghost" onClick={() => void doDeleteTemplate(t.id)}>
                  <Trash2Icon className="size-4" />
                </Button>
              </div>
            ))}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setUploadOpen(false)}>取消</Button>
            <Button onClick={() => void doUploadTemplate()} disabled={saving}>
              {saving && <Loader2Icon className="mr-2 size-4 animate-spin" />} 上传
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
