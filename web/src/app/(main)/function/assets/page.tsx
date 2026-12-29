"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import {
  BuildingIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  DownloadIcon,
  GlobeIcon,
  KeyRoundIcon,
  LayoutTemplateIcon,
  type LucideIcon,
  NetworkIcon,
  RefreshCwIcon,
  SearchIcon,
  SmartphoneIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AssetDslSearch } from "@/components/asset-dsl-search";
import { IntelligencePanel } from "@/components/intelligence-panel";
import { ScopeTextEditor } from "@/components/scope-text-editor";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { parseCompanyScopeText } from "@/lib/company-scope";
import type { Asset, AssetFilter, AssetFilterFacets, Company, CompanyScopeRule, POCTemplate } from "@/lib/types";
import { cn } from "@/lib/utils";

function statusTone(code: number) {
  if (code >= 500) return "text-red-500";
  if (code >= 400) return "text-amber-500";
  if (code >= 300) return "text-blue-500";
  if (code >= 200) return "text-emerald-500";
  return "text-muted-foreground";
}

const PAGE_SIZES = [25, 50, 100, 200];

const TABS: { key: string; label: string; icon: LucideIcon }[] = [
  { key: "company", label: "企业", icon: BuildingIcon },
  { key: "root_domain", label: "根域名", icon: GlobeIcon },
  { key: "ip", label: "IP", icon: NetworkIcon },
  { key: "subdomain", label: "子域名", icon: GlobeIcon },
  { key: "app", label: "应用", icon: SmartphoneIcon },
  { key: "service", label: "服务", icon: LayoutTemplateIcon },
];

function AssetsContent() {
  const searchParams = useSearchParams();
  const requestedAsset = searchParams.get("asset") ?? "";
  const [assetTarget, setAssetTarget] = React.useState<{ id: number; type: string }>();
  const [assetTargetError, setAssetTargetError] = React.useState("");
  React.useEffect(() => {
    let alive = true;
    setAssetTarget(undefined);
    setAssetTargetError("");
    if (!/^[1-9]\d*$/.test(requestedAsset)) return;
    api
      .searchAssets(`id==${requestedAsset}`, "", 1)
      .then((r) => {
        if (!alive) return;
        const asset = r.assets[0];
        if (!asset) {
          setAssetTargetError(`资产 #${requestedAsset} 不存在或已删除`);
          return;
        }
        setAssetTarget({ id: asset.id, type: asset.type });
        setTab(asset.type);
        setPage(0);
        setIntelligenceAsset(null);
      })
      .catch((e) => {
        if (alive) setAssetTargetError((e as Error).message);
      });
    return () => {
      alive = false;
    };
  }, [requestedAsset]);
  const [intelligenceAsset, setIntelligenceAsset] = React.useState<number | null>(null);
  const [rows, setRows] = React.useState<Asset[]>([]);
  const [total, setTotal] = React.useState(0);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [counts, setCounts] = React.useState<Record<string, number>>({});
  // 加载失败要可见：静默吞错会让空列表看起来像「数据没了」。
  const [companiesError, setCompaniesError] = React.useState("");
  const [countsError, setCountsError] = React.useState("");
  const [tab, setTab] = React.useState("company");
  const [query, setQuery] = React.useState("");
  // ---- 结构化筛选（关键词 + 多维）----
  // 与 DSL 搜索并存：DSL 要懂语法，筛选面板给不熟语法的人用。
  // 任一条件非空时走 /api/assets/filter，否则保持原有按 type 分页的行为。
  const [kw, setKw] = React.useState("");
  const [kwQ, setKwQ] = React.useState("");
  const [fCompany, setFCompany] = React.useState("");
  const [fTier, setFTier] = React.useState("");
  const [fStatus, setFStatus] = React.useState("");
  const [fServiceType, setFServiceType] = React.useState("");
  const [fTech, setFTech] = React.useState("");
  const [fHoneypot, setFHoneypot] = React.useState("");
  const [fHasFinding, setFHasFinding] = React.useState(false);
  const [fSort, setFSort] = React.useState("");
  const [facets, setFacets] = React.useState<AssetFilterFacets | null>(null);
  const [exporting, setExporting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [dslError, setDslError] = React.useState("");
  const [refreshKey, setRefreshKey] = React.useState(0);
  const assetsRequestRef = React.useRef(0);
  const [rowsTab, setRowsTab] = React.useState("");

  // asset selection & delete
  const [selected, setSelected] = React.useState<Set<number>>(new Set());
  const [deleteIds, setDeleteIds] = React.useState<number[]>([]);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  // 已选资产 → POC 漏扫任务
  const [pocScanOpen, setPocScanOpen] = React.useState(false);

  // company selection & delete
  const [companySelected, setCompanySelected] = React.useState<Set<number>>(new Set());
  const [companyDeleteTargets, setCompanyDeleteTargets] = React.useState<Company[]>([]);
  const [companyDeleteAssets, setCompanyDeleteAssets] = React.useState(false);
  const [companyDeleting, setCompanyDeleting] = React.useState(false);

  // Companies + per-type counts (tab badges) — loaded on demand, no background polling.
  const loadMeta = React.useCallback(() => {
    api
      .companies()
      .then((list) => {
        setCompanies(list);
        setCompaniesError("");
        // A company deleted elsewhere must not stay selected, or the batch would
        // report a deletion that never happened.
        setCompanySelected((prev) => {
          const alive = new Set(list.map((c) => c.id));
          const next = new Set<number>();
          prev.forEach((id) => {
            if (alive.has(id)) next.add(id);
          });
          return next.size === prev.size ? prev : next;
        });
      })
      .catch((e) => {
        // 保留上一次快照，但必须让用户知道加载失败了：
        // 静默吞错会让「企业」页看起来像「数据没了」，而实际只是这次没拉到。
        setCompaniesError(String((e as Error)?.message ?? e));
      });
    api
      .assetCounts()
      .then((c) => {
        setCounts(c);
        setCountsError("");
      })
      .catch((e) => {
        setCountsError(String((e as Error)?.message ?? e));
      });
  }, []);

  // Manual refresh: reload counts/companies and re-fetch the current page.
  const refresh = React.useCallback(() => {
    loadMeta();
    setRefreshKey((k) => k + 1);
    setSelected(new Set());
    setCompanySelected(new Set());
  }, [loadMeta]);

  const toggleSelect = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = (ids: number[]) => {
    setSelected((prev) => {
      const allSelected = ids.every((id) => prev.has(id));
      const next = new Set(prev);
      if (allSelected) {
        ids.forEach((id) => {
          next.delete(id);
        });
      } else {
        ids.forEach((id) => {
          next.add(id);
        });
      }
      return next;
    });
  };

  const openDelete = (ids: number[]) => {
    setDeleteIds(ids);
    setDeleteOpen(true);
  };

  const toggleCompanySelect = (id: number) => {
    setCompanySelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleCompanySelectAll = (ids: number[]) => {
    setCompanySelected((prev) => {
      const allSelected = ids.length > 0 && ids.every((id) => prev.has(id));
      return allSelected ? new Set<number>() : new Set(ids);
    });
  };

  // Header checkbox state for the 企业 table, which is never paginated: every row
  // is on screen, so "all" means the whole list.
  const companySelectAllState = (): boolean | "indeterminate" => {
    if (companies.length === 0 || companySelected.size === 0) return false;
    if (companySelected.size >= companies.length) return true;
    return "indeterminate";
  };

  const confirmDelete = async () => {
    setDeleting(true);
    try {
      const res = await api.deleteAssets(deleteIds);
      toast.success(`已删除 ${res.deleted} 条资产`);
      setSelected(new Set());
      refresh();
    } catch (e) {
      toast.error(`删除失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setDeleting(false);
      setDeleteOpen(false);
    }
  };

  const confirmDeleteCompany = async () => {
    const ids = companyDeleteTargets.map((c) => c.id);
    if (ids.length === 0) return;
    setCompanyDeleting(true);
    try {
      const res = await api.deleteCompaniesBatch(ids, companyDeleteAssets);
      const parts = [
        res.deleted > 1 ? `已删除 ${res.deleted} 个企业` : "已删除企业",
        companyDeleteAssets && res.assets_deleted > 0 ? `同时删除 ${res.assets_deleted} 条资产` : "",
        res.deleted < res.requested ? `${res.requested - res.deleted} 个企业已不存在` : "",
      ].filter(Boolean);
      toast.success(parts.join("，"));
      refresh();
    } catch (e) {
      toast.error(`删除失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setCompanyDeleting(false);
      setCompanyDeleteTargets([]);
      setCompanyDeleteAssets(false);
    }
  };

  React.useEffect(() => {
    loadMeta();
  }, [loadMeta]);

  // Reset query + page + selection when switching tabs
  // biome-ignore lint/correctness/useExhaustiveDependencies: tab changes intentionally reset tab-local controls.
  React.useEffect(() => {
    setQuery(assetTarget?.type === tab ? `id==${assetTarget.id}` : "");
    setDslError("");
    setSelected(new Set());
    setRows([]);
    setRowsTab("");
    setTotal(0);
    setLoaded(false);
  }, [tab, assetTarget]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: these controls intentionally reset server pagination.
  React.useEffect(() => setPage(0), [tab, size, query]);

  const dslMode = query.trim() !== "";

  const assetFilter: AssetFilter = React.useMemo(() => {
    const f: AssetFilter = {};
    if (kwQ) f.q = kwQ;
    if (fCompany) f.company_id = Number(fCompany);
    if (fTier) f.value_tier = fTier;
    if (fStatus) f.status_class = fStatus;
    if (fServiceType) f.service_type = fServiceType;
    if (fTech) f.tech = fTech;
    if (fHoneypot) f.honeypot = fHoneypot;
    if (fHasFinding) f.has_finding = true;
    if (fSort) f.sort = fSort;
    return f;
  }, [kwQ, fCompany, fTier, fStatus, fServiceType, fTech, fHoneypot, fHasFinding, fSort]);

  // 有任一结构化条件才算「筛选模式」；此时忽略 DSL（两者都是服务端过滤，混用语义不清）。
  const filterMode = Object.keys(assetFilter).length > 0;

  // 筛选条件变化时回到第一页：否则停留在超出范围的页码上会一直显示空表。
  React.useEffect(() => setPage(0), []);

  // Server-side paginated page loader for the active data tab (company tab excluded).
  // 筛选模式（filterMode）下忽略 DSL：两者都是服务端过滤，混用语义不清。
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is an explicit manual-reload trigger.
  React.useEffect(() => {
    if (tab === "company") return;
    const request = ++assetsRequestRef.current;
    const dsl = query.trim();
    setLoading(true);
    const offset = page * size;
    const run = async () => {
      try {
        const r = filterMode
          ? await api.assetsFiltered({ ...assetFilter, type: tab }, size, offset)
          : dsl
            ? await api.searchAssets(dsl, tab, size, offset)
            : await api.assets(tab, size, offset);
        if (assetsRequestRef.current !== request) return;
        setRows(r.assets);
        setRowsTab(tab);
        setTotal(r.total);
        setDslError("");
      } catch (e) {
        if (assetsRequestRef.current !== request) return;
        setDslError(String((e as Error)?.message ?? e));
        setRows([]);
        setRowsTab(tab);
        setTotal(0);
      } finally {
        if (assetsRequestRef.current === request) {
          setLoading(false);
          setLoaded(true);
        }
      }
    };
    const tid = setTimeout(run, dsl || filterMode ? 400 : 0);
    return () => {
      clearTimeout(tid);
      if (assetsRequestRef.current === request) assetsRequestRef.current++;
    };
  }, [tab, page, size, query, refreshKey, filterMode, assetFilter]);

  React.useEffect(() => {
    if (tab === "company") return;
    const lastPage = Math.max(0, Math.ceil(total / size) - 1);
    if (page > lastPage) setPage(lastPage);
  }, [page, size, tab, total]);

  const companyById = React.useMemo(() => {
    const m = new Map<number, string>();
    for (const c of companies) m.set(c.id, c.name);
    return m;
  }, [companies]);

  const companyName = (id?: number) => (id ? (companyById.get(id) ?? "") : "");

  const tabCounts: Record<string, number> = { ...counts, company: companies.length };
  const totalAssets = Object.values(counts).reduce((a, b) => a + b, 0);

  // rows are already the current server-side page.
  const tabData = (type: string): Asset[] => (rowsTab === type ? rows : []);
  const currentRows = tabData(tab);
  const slice = <T,>(list: T[]) => list;

  const resetFilter = () => {
    setKw("");
    setKwQ("");
    setFCompany("");
    setFTier("");
    setFStatus("");
    setFServiceType("");
    setFTech("");
    setFHoneypot("");
    setFHasFinding(false);
    setFSort("");
  };

  // 关键词防抖
  React.useEffect(() => {
    const t = setTimeout(() => setKwQ(kw.trim()), 300);
    return () => clearTimeout(t);
  }, [kw]);

  // 筛选器可选值：只在首次进入时拉一次（16 万行聚合一次约 1-2s，不适合反复拉）。
  React.useEffect(() => {
    let alive = true;
    api
      .assetFilterFacets()
      .then((f) => alive && setFacets(f))
      .catch(() => {
        /* facets 拉不到时下拉框退化为空，不影响主流程 */
      });
    return () => {
      alive = false;
    };
  }, []);

  const doExport = async (format: "csv" | "json") => {
    setExporting(true);
    try {
      // 选中项优先：勾了行就只导出勾中的，否则导出当前筛选条件下的全部。
      const ids = selected.size > 0 ? Array.from(selected) : undefined;
      const r = await api.exportAssets({ ...assetFilter, type: tab === "company" ? undefined : tab }, format, ids);
      toast.success(`已导出 ${r.name}（${(r.size / 1024).toFixed(1)} KB）`);
    } catch (e) {
      toast.error(`导出失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setExporting(false);
    }
  };

  const searchBox = (
    <AssetDslSearch
      query={query}
      onChange={setQuery}
      loading={loading}
      error={dslError}
      count={dslMode ? total : undefined}
    />
  );

  const filterBar = (
    <div className="flex flex-wrap items-center gap-2">
      <div className="relative">
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input
          value={kw}
          onChange={(e) => setKw(e.target.value)}
          placeholder="搜域名 / IP / URL / 标题 / 服务名 / ICP"
          className="h-8 w-72 pl-7"
        />
      </div>
      <Select value={fCompany || "all"} onValueChange={(v) => setFCompany(v === "all" ? "" : v)}>
        <SelectTrigger className="h-8 w-40">
          <SelectValue placeholder="归属单位" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部单位</SelectItem>
          {companies.map((c) => (
            <SelectItem key={c.id} value={String(c.id)}>
              {c.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={fTier || "all"} onValueChange={(v) => setFTier(v === "all" ? "" : v)}>
        <SelectTrigger className="h-8 w-28">
          <SelectValue placeholder="价值分级" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部分级</SelectItem>
          {(facets?.value_tiers ?? []).map((t) => (
            <SelectItem key={t.value} value={t.value}>
              {t.value}（{t.count}）
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={fStatus || "all"} onValueChange={(v) => setFStatus(v === "all" ? "" : v)}>
        <SelectTrigger className="h-8 w-28">
          <SelectValue placeholder="状态码" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部状态码</SelectItem>
          {(facets?.status_classes ?? []).map((t) => (
            <SelectItem key={t.value} value={t.value}>
              {t.value}（{t.count}）
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={fServiceType || "all"} onValueChange={(v) => setFServiceType(v === "all" ? "" : v)}>
        <SelectTrigger className="h-8 w-32">
          <SelectValue placeholder="服务类型" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部服务类型</SelectItem>
          {(facets?.service_types ?? []).map((t) => (
            <SelectItem key={t.value} value={t.value}>
              {t.value}（{t.count}）
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={fTech || "all"} onValueChange={(v) => setFTech(v === "all" ? "" : v)}>
        <SelectTrigger className="h-8 w-36">
          <SelectValue placeholder="技术栈" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部技术栈</SelectItem>
          {(facets?.technologies ?? []).map((t) => (
            <SelectItem key={t.value} value={t.value}>
              {t.value}（{t.count}）
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Select value={fHoneypot || "all"} onValueChange={(v) => setFHoneypot(v === "all" ? "" : v)}>
        <SelectTrigger className="h-8 w-28">
          <SelectValue placeholder="蜜罐" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">不限</SelectItem>
          <SelectItem value="exclude">排除蜜罐</SelectItem>
          <SelectItem value="only">只看蜜罐</SelectItem>
        </SelectContent>
      </Select>
      <Select value={fSort || "all"} onValueChange={(v) => setFSort(v === "all" ? "" : v)}>
        <SelectTrigger className="h-8 w-32">
          <SelectValue placeholder="排序" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">最近发现</SelectItem>
          <SelectItem value="value">价值分级</SelectItem>
          <SelectItem value="findings">漏洞数</SelectItem>
          <SelectItem value="id">ID</SelectItem>
        </SelectContent>
      </Select>
      <div className="flex items-center gap-1.5 text-muted-foreground text-xs">
        <Checkbox id="filter-has-finding" checked={fHasFinding} onCheckedChange={(v) => setFHasFinding(v === true)} />
        <label htmlFor="filter-has-finding" className="cursor-pointer">
          只看有漏洞
        </label>
      </div>
      {filterMode ? (
        <Button variant="ghost" size="sm" onClick={resetFilter}>
          <XIcon className="size-3.5" /> 清空筛选
        </Button>
      ) : null}
      <div className="ml-auto flex items-center gap-2">
        <Button variant="outline" size="sm" disabled={exporting} onClick={() => void doExport("csv")}>
          <DownloadIcon className="size-3.5" /> {exporting ? "导出中…" : "导出 CSV"}
        </Button>
        <Button variant="outline" size="sm" disabled={exporting} onClick={() => void doExport("json")}>
          <DownloadIcon className="size-3.5" /> JSON
        </Button>
      </div>
    </div>
  );

  return (
    <div className="flex h-[calc(100vh-6rem)] min-h-0 flex-col gap-4">
      {assetTargetError ? (
        <p role="alert" className="text-destructive text-sm">
          {assetTargetError}
        </p>
      ) : null}
      {companiesError ? (
        <p role="alert" className="text-destructive text-sm">
          企业列表加载失败：{companiesError}（数据仍在库里，只是本次请求失败；点「刷新」重试）
        </p>
      ) : null}
      {countsError ? (
        <p role="alert" className="text-destructive text-sm">
          资产计数加载失败：{countsError}
        </p>
      ) : null}
      <Dialog
        open={intelligenceAsset !== null}
        onOpenChange={(open) => {
          if (!open) setIntelligenceAsset(null);
        }}
      >
        <DialogContent className="sm:max-w-5xl">
          <DialogHeader>
            <DialogTitle>资产 #{intelligenceAsset} 的关联情报</DialogTitle>
            <DialogDescription>按来源任务查看凭据、线索和敏感数据。</DialogDescription>
          </DialogHeader>
          {intelligenceAsset !== null ? (
            <IntelligencePanel
              key={intelligenceAsset}
              scope="assets"
              scopeId={String(intelligenceAsset)}
              onNavigate={() => setIntelligenceAsset(null)}
            />
          ) : null}
        </DialogContent>
      </Dialog>
      <PocScanDialog open={pocScanOpen} onOpenChange={setPocScanOpen} assetIds={Array.from(selected)} />
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">资产</h1>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-muted-foreground text-sm">
            共 <span className="tabular-nums">{totalAssets}</span> 项资产
          </span>
          {tab !== "company" ? (
            <Button
              variant="outline"
              size="sm"
              disabled={selected.size !== 1}
              title="选择一项资产查看关联情报"
              onClick={() => setIntelligenceAsset(Array.from(selected)[0])}
            >
              关联情报
            </Button>
          ) : null}
          {tab !== "company" && selected.size > 0 && (
            <Button variant="outline" size="sm" onClick={() => setPocScanOpen(true)}>
              POC 漏扫 ({selected.size})
            </Button>
          )}
          {selected.size > 0 && (
            <Button variant="destructive" size="sm" onClick={() => openDelete(Array.from(selected) as number[])}>
              <Trash2Icon className="size-3.5" /> 删除已选 ({selected.size})
            </Button>
          )}
          {tab === "company" && companySelected.size > 0 ? (
            <Button
              variant="destructive"
              size="sm"
              onClick={() => setCompanyDeleteTargets(companies.filter((c) => companySelected.has(c.id)))}
            >
              <Trash2Icon className="size-3.5" /> 删除已选 ({companySelected.size})
            </Button>
          ) : null}
          <Button variant="outline" size="sm" onClick={refresh} disabled={loading}>
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} /> 刷新
          </Button>
          <CompanyDialog onSaved={refresh} />
        </div>
      </div>

      {filterBar}

      <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-4">
        <div className="overflow-x-auto overflow-y-hidden">
          <TabsList variant="default">
            {TABS.map((t) => (
              <TabsTrigger key={t.key} value={t.key}>
                <t.icon className="size-3.5" />
                {t.label}
                <span className="ml-1 text-muted-foreground tabular-nums">{tabCounts[t.key]}</span>
              </TabsTrigger>
            ))}
          </TabsList>
        </div>

        {/* 企业 */}
        <TabsContent value="company" className="mt-0 flex min-h-0 flex-1 flex-col">
          <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
            <div className="min-h-0 flex-1 overflow-auto">
              <Table>
                <TableHeader className="sticky top-0 z-10 bg-card">
                  <TableRow>
                    <TableHead className="w-8">
                      <Checkbox
                        checked={companySelectAllState()}
                        onCheckedChange={() => toggleCompanySelectAll(companies.map((c) => c.id))}
                        aria-label="全选企业"
                      />
                    </TableHead>
                    <TableHead>企业</TableHead>
                    <TableHead className="w-24 text-right">资产数</TableHead>
                    <TableHead>资产范围</TableHead>
                    <TableHead className="w-36 text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {companies.map((c) => (
                    <TableRow key={c.id} className={companySelected.has(c.id) ? "bg-muted/40" : undefined}>
                      <TableCell className="w-8 pr-0">
                        <Checkbox
                          checked={companySelected.has(c.id)}
                          onCheckedChange={() => toggleCompanySelect(c.id)}
                          aria-label={`选择企业 ${c.name}`}
                        />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <CompanyAvatar name={c.name} logo={c.logo} />
                          <span className="font-medium">{c.name}</span>
                        </div>
                      </TableCell>
                      <TableCell className="text-right text-sm tabular-nums">{c.asset_count}</TableCell>
                      <TableCell>
                        {c.scope?.length ? (
                          <div className="flex flex-wrap gap-1">
                            {c.scope.map((s, i) => (
                              <Badge key={i} variant="secondary" className="font-mono text-[11px]">
                                {s.raw}
                              </Badge>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground text-xs">未设置范围</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <EditScopeDialog company={c} onSaved={refresh} />
                          <AppendScopeDialog company={c} onSaved={refresh} />
                          <RefreshCompanyButton company={c} onDone={refresh} />
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7 text-muted-foreground hover:text-destructive"
                            onClick={() => {
                              setCompanyDeleteTargets([c]);
                              setCompanyDeleteAssets(false);
                            }}
                            aria-label={`删除企业 ${c.name}`}
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                  {companies.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={5} className="py-10 text-center text-muted-foreground text-sm">
                        还没有企业。点击右上角「新增企业」并填写资产范围，系统会自动认领命中的资产。
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>
          </Card>
        </TabsContent>

        {/* 根域名 */}
        <TabsContent value="root_domain" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          {searchBox}
          <AssetCard
            cols={["", "域名", "ICP 备案", "归属企业", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("root_domain")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="font-medium font-mono text-xs">{a.domain}</TableCell>
                <TableCell className="text-xs">{a.icp || "—"}</TableCell>
                <TableCell className="text-xs">
                  {companyName(a.company_id) || <span className="text-muted-foreground">未归属</span>}
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <Button
                    variant="ghost"
                    size="icon"
                    className="size-7 text-muted-foreground hover:text-destructive"
                    onClick={() => openDelete([a.id])}
                    aria-label={`删除资产 ${a.domain || a.id}`}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* IP */}
        <TabsContent value="ip" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          {searchBox}
          <AssetCard
            cols={["", "IP", "C段", "绑定域名", "开放端口", "企业", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("ip")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="font-medium font-mono text-xs">{a.ip}</TableCell>
                <TableCell className="font-mono text-xs">{a.c_segment || "—"}</TableCell>
                <TableCell>
                  <Chips items={a.bound_domains ?? []} mono />
                </TableCell>
                <TableCell>
                  <Chips
                    items={(a.open_ports ?? []).map((p) => (p.service ? `${p.port}/${p.service}` : String(p.port)))}
                    mono
                  />
                </TableCell>
                <TableCell className="text-xs">
                  {companyName(a.company_id) || <span className="text-muted-foreground">未归属</span>}
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <Button
                    variant="ghost"
                    size="icon"
                    className="size-7 text-muted-foreground hover:text-destructive"
                    onClick={() => openDelete([a.id])}
                    aria-label={`删除资产 ${a.ip || a.id}`}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* 子域名 */}
        <TabsContent value="subdomain" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          {searchBox}
          <AssetCard
            cols={["", "域名", "根域名", "解析类型", "解析值", "企业", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("subdomain")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="font-medium font-mono text-xs">{a.domain}</TableCell>
                <TableCell className="font-mono text-xs">{a.root_domain || "—"}</TableCell>
                <TableCell className="text-xs">{a.record_type || "—"}</TableCell>
                <TableCell className="max-w-xs truncate font-mono text-xs">
                  {(Array.isArray(a.record_value) ? a.record_value.join(", ") : a.record_value) || "—"}
                </TableCell>
                <TableCell className="text-xs">
                  {companyName(a.company_id) || <span className="text-muted-foreground">未归属</span>}
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <Button
                    variant="ghost"
                    size="icon"
                    className="size-7 text-muted-foreground hover:text-destructive"
                    onClick={() => openDelete([a.id])}
                    aria-label={`删除资产 ${a.domain || a.id}`}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* 应用 */}
        <TabsContent value="app" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          {searchBox}
          <AssetCard
            cols={["", "应用名", "Bundle ID", "分类", "ICP 备案", "企业", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("app")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="font-medium text-xs">{a.app_name || "—"}</TableCell>
                <TableCell className="font-mono text-xs">{a.bundle_id || "—"}</TableCell>
                <TableCell className="text-xs">{a.category || "—"}</TableCell>
                <TableCell className="text-xs">{a.app_icp || "—"}</TableCell>
                <TableCell className="text-xs">
                  {companyName(a.company_id) || <span className="text-muted-foreground">未归属</span>}
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <Button
                    variant="ghost"
                    size="icon"
                    className="size-7 text-muted-foreground hover:text-destructive"
                    onClick={() => openDelete([a.id])}
                    aria-label={`删除资产 ${a.app_name || a.id}`}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* 服务 */}
        <TabsContent value="service" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          {searchBox}
          <AssetCard
            cols={["", "服务", "域名", "IP", "端口", "状态码", "标题", "指纹", "认证", "企业", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("service")).map((a) => {
              const isHttp = a.service_type === "http";
              const svc = a.service_name || (isHttp ? "http" : "") || a.service_type || "";
              let domainCell: React.ReactNode = "—";
              if (isHttp && a.url) {
                domainCell = (
                  <a
                    href={a.url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-blue-600 hover:underline dark:text-blue-400"
                  >
                    {a.domain || a.url}
                  </a>
                );
              } else if (a.domain) {
                domainCell = a.domain;
              }
              return (
                <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                  <TableCell className="w-8 pr-0">
                    <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                  </TableCell>
                  <TableCell className="text-xs">
                    <Badge variant={isHttp ? "default" : "secondary"} className="font-mono text-[10px]">
                      {svc || "—"}
                    </Badge>
                  </TableCell>
                  <TableCell className="max-w-[14rem] truncate font-mono text-xs" title={a.domain || a.url}>
                    {domainCell}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{a.ip || "—"}</TableCell>
                  <TableCell className="font-mono text-xs tabular-nums">{a.port || "—"}</TableCell>
                  <TableCell>
                    {a.status_code != null ? (
                      <span className={cn("font-mono font-semibold text-xs tabular-nums", statusTone(a.status_code))}>
                        {a.status_code}
                      </span>
                    ) : (
                      "—"
                    )}
                  </TableCell>
                  <TableCell className="max-w-[12rem] truncate text-xs" title={a.page_title}>
                    {a.page_title || "—"}
                  </TableCell>
                  <TableCell>
                    <Chips items={a.technologies ?? []} />
                  </TableCell>
                  <TableCell>
                    {(a.auth ?? []).length === 0 ? (
                      <span className="text-muted-foreground text-xs">—</span>
                    ) : (
                      (a.auth ?? []).map((authItem, i) => {
                        const item = authItem as Record<string, string>;
                        const label = item.type || item.username || "认证";
                        return (
                          <span key={i} className="inline-flex items-center gap-1 text-[11px]">
                            <KeyRoundIcon className="size-3 text-muted-foreground" />
                            <span className="font-mono">{label}</span>
                          </span>
                        );
                      })
                    )}
                  </TableCell>
                  <TableCell className="text-xs">
                    {companyName(a.company_id) || <span className="text-muted-foreground">未归属</span>}
                  </TableCell>
                  <TableCell className="w-8 pl-0">
                    <Button
                      variant="ghost"
                      size="icon"
                      className="size-7 text-muted-foreground hover:text-destructive"
                      onClick={() => openDelete([a.id])}
                      aria-label={`删除资产 ${a.url || a.id}`}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })}
          </AssetCard>
        </TabsContent>
      </Tabs>

      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认删除</AlertDialogTitle>
            <AlertDialogDescription>
              将永久删除 <span className="font-semibold tabular-nums">{deleteIds.length}</span>{" "}
              条资产记录，此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void confirmDelete();
              }}
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? "删除中…" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={companyDeleteTargets.length > 0}
        onOpenChange={(o) => {
          if (!o) {
            setCompanyDeleteTargets([]);
            setCompanyDeleteAssets(false);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {companyDeleteTargets.length > 1
                ? `删除 ${companyDeleteTargets.length} 个企业`
                : `删除企业 · ${companyDeleteTargets[0]?.name}`}
            </AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-3">
                <p>
                  此操作将永久删除
                  <span className="font-semibold tabular-nums"> {companyDeleteTargets.length} </span>
                  个企业及其资产范围配置，不可撤销。
                </p>
                {companyDeleteTargets.length > 1 ? (
                  <p className="text-muted-foreground text-xs">
                    {companyDeleteTargets
                      .slice(0, 8)
                      .map((c) => c.name)
                      .join("、")}
                    {companyDeleteTargets.length > 8 ? ` 等 ${companyDeleteTargets.length} 个企业` : ""}
                  </p>
                ) : null}
                <label
                  htmlFor="delete-assets-opt"
                  className="flex cursor-pointer items-center gap-2.5 rounded-md border p-3 hover:bg-muted/50"
                >
                  <Checkbox
                    id="delete-assets-opt"
                    checked={companyDeleteAssets}
                    onCheckedChange={(v) => setCompanyDeleteAssets(!!v)}
                  />
                  <span className="text-sm leading-snug">
                    同时删除{companyDeleteTargets.length > 1 ? "这些" : "该"}企业下的所有资产
                    <span className="block text-muted-foreground text-xs">不勾选则保留资产，仅取消归属关系</span>
                  </span>
                </label>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={companyDeleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void confirmDeleteCompany();
              }}
              disabled={companyDeleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {companyDeleting ? "删除中…" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function AssetCard({
  cols,
  loaded,
  total,
  page,
  size,
  onSize,
  onPage,
  rows: dataRows,
  selected,
  onToggleAll,
  children,
}: {
  cols: string[];
  loaded: boolean;
  total: number;
  page: number;
  size: number;
  onSize: React.Dispatch<React.SetStateAction<number>>;
  onPage: React.Dispatch<React.SetStateAction<number>>;
  rows?: Asset[];
  selected?: Set<number>;
  onToggleAll?: (ids: number[]) => void;
  children: React.ReactNode;
}) {
  const childRows = React.Children.toArray(children);
  const pageCount = Math.max(1, Math.ceil(total / size));
  const start = total === 0 ? 0 : page * size + 1;
  const end = page * size + childRows.length;

  const pageIds = dataRows?.map((r) => r.id) ?? [];
  const allSelected = pageIds.length > 0 && selected != null && pageIds.every((id) => selected.has(id));
  const someSelected = selected != null && pageIds.some((id) => selected.has(id));

  return (
    <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
      <div className="scrollbar-thin scrollbar-track-transparent min-h-0 flex-1 overflow-auto">
        <Table>
          <TableHeader className="sticky top-0 z-10 bg-card">
            <TableRow>
              {cols.map((c, i) =>
                c === "" && i === 0 && onToggleAll ? (
                  <TableHead key={i} className="w-8 pr-0">
                    <Checkbox
                      checked={allSelected ? true : someSelected ? "indeterminate" : false}
                      onCheckedChange={() => onToggleAll(pageIds)}
                    />
                  </TableHead>
                ) : (
                  <TableHead key={c + i}>{c}</TableHead>
                ),
              )}
            </TableRow>
          </TableHeader>
          <TableBody>
            {childRows.length > 0 ? (
              childRows
            ) : (
              <TableRow>
                <TableCell colSpan={cols.length} className="py-12 text-center text-muted-foreground text-sm">
                  {loaded ? "暂无数据。" : "加载中…"}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      {total > 0 && (
        <div className="flex shrink-0 items-center gap-2 border-t px-3 py-1.5 text-muted-foreground text-xs">
          <Select value={String(size)} onValueChange={(v) => onSize(Number(v))}>
            <SelectTrigger size="sm" className="h-7 w-24">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {PAGE_SIZES.map((n) => (
                  <SelectItem key={n} value={String(n)}>
                    {n} / 页
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <span className="tabular-nums">
            {start}–{end} / {total}
          </span>
          {pageCount > 1 && (
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="icon"
                className="size-7"
                disabled={page <= 0}
                onClick={() => onPage((p) => Math.max(0, p - 1))}
              >
                <ChevronLeftIcon />
              </Button>
              <span className="tabular-nums">
                {page + 1} / {pageCount}
              </span>
              <Button
                variant="outline"
                size="icon"
                className="size-7"
                disabled={page + 1 >= pageCount}
                onClick={() => onPage((p) => Math.min(pageCount - 1, p + 1))}
              >
                <ChevronRightIcon />
              </Button>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function Chips({ items, mono }: { items: string[]; mono?: boolean }) {
  const clean = items.filter(Boolean);
  if (clean.length === 0) return <span className="text-muted-foreground text-xs">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {clean.map((s, i) => (
        <Badge key={i} variant="outline" className={cn("text-[10px]", mono && "font-mono")}>
          {s}
        </Badge>
      ))}
    </div>
  );
}

function CompanyAvatar({ name, logo }: { name: string; logo?: string }) {
  const initial = (name.trim()[0] ?? "?").toUpperCase();
  return (
    <Avatar className="size-7 shrink-0">
      {logo ? <AvatarImage src={logo} alt={name} /> : null}
      <AvatarFallback className="text-xs">{initial}</AvatarFallback>
    </Avatar>
  );
}

// 后端返回的 warnings 说的是既有数据问题（不是本次提交的行有错），保存本身已经
// 成功。给更长的停留时间，因为它需要用户去处理具体的资产，扫一眼标题不够。
function showScopeWarnings(warnings?: string[]) {
  for (const warning of warnings ?? []) {
    toast.warning(warning, { duration: 15000 });
  }
}

function savedScopeRules(company: Company): CompanyScopeRule[] {
  return (company.scope ?? [])
    .map((scope) => ({ kind: scope.kind, value: scope.raw.trim() }))
    .filter((scope) => scope.value);
}

function savedScopeText(company: Company): string {
  return savedScopeRules(company)
    .map((scope) => scope.value)
    .join("\n");
}

// 新增企业使用与任务、LLM 编辑一致的右侧抽屉。
function CompanyDialog({ onSaved }: { onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [scopeText, setScopeText] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const parsedScope = React.useMemo(() => parseCompanyScopeText(scopeText), [scopeText]);

  React.useEffect(() => {
    if (!open) return;
    setName("");
    setScopeText("");
  }, [open]);

  const submit = async () => {
    if (!name.trim()) {
      toast.error("请填写企业名称");
      return;
    }
    if (parsedScope.errors.length > 0) {
      toast.error("请修正无效的资产范围");
      return;
    }
    setBusy(true);
    try {
      const res = await api.createCompany(name.trim(), parsedScope.rules);
      const added = res.scope_added ?? 0;
      const invalid = res.scope_invalid ?? 0;
      if (invalid > 0) toast.warning(`已创建企业，添加 ${added} 条范围；${invalid} 行无效`);
      else toast.success(`已创建企业，添加 ${added} 条范围`);
      setOpen(false);
      onSaved();
    } catch (e) {
      const msg = String((e as Error)?.message ?? e);
      if (/:\s*409$/.test(msg)) toast.error("企业已存在，请换个名称");
      else toast.error(`保存失败：${msg}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm">
          <BuildingIcon data-icon="inline-start" /> 新增企业
        </Button>
      </SheetTrigger>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[520px]! sm:max-w-[520px]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>新增企业</SheetTitle>
          <SheetDescription>配置企业及其资产范围。关键词只作为 Agent 提示，不会自动归属资产。</SheetDescription>
        </SheetHeader>
        <div className="flex-1 overflow-y-auto p-6">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="cn-name">企业名称</FieldLabel>
              <Input
                id="cn-name"
                placeholder="如 Acme Corp（名称唯一）"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <ScopeTextEditor id="cn-scope" value={scopeText} onValueChange={setScopeText} parsed={parsedScope} />
          </FieldGroup>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={submit} disabled={busy || !name.trim() || parsedScope.errors.length > 0}>
            {busy ? "保存中…" : "保存"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

// 编辑（覆盖）资产范围弹窗
// RefreshCompanyButton：一键重跑 ICP 查询 + 子域名枚举 + 资产测绘。
// 三步在服务端串起来，这里只负责发起与结果提示。
function RefreshCompanyButton({ company, onDone }: { company: Company; onDone: () => void }) {
  const [busy, setBusy] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [result, setResult] = React.useState<{
    icp_started: boolean;
    icp_note?: string;
    domains: string[];
    nets: string[];
    subdomain_created: boolean;
    subdomain_error?: string;
    subdomain_task_id?: number;
    scan_created: boolean;
    scan_error?: string;
    scan_task_id?: number;
  } | null>(null);

  const run = async () => {
    setBusy(true);
    try {
      const r = await api.refreshCompany(company.id);
      setResult(r);
      setOpen(true);
      const parts: string[] = [];
      if (r.icp_started) parts.push("ICP 查询已发起");
      if (r.subdomain_created) parts.push(`子域名枚举 #${r.subdomain_task_id}`);
      if (r.scan_created) parts.push(`资产测绘 #${r.scan_task_id}`);
      if (parts.length) toast.success(`已发起：${parts.join("、")}`);
      else toast.warning("没有可用的域名或 IP，未发起任何任务");
      onDone();
    } catch (e) {
      toast.error(`更新失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button
        variant="ghost"
        size="icon"
        className="size-7 text-muted-foreground hover:text-foreground"
        disabled={busy}
        onClick={() => void run()}
        aria-label={`更新企业 ${company.name}`}
        title="更新：重跑 ICP 查询、子域名枚举与资产测绘"
      >
        <RefreshCwIcon className={cn("size-3.5", busy && "animate-spin")} />
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>已发起更新：{company.name}</DialogTitle>
            <DialogDescription>
              三项任务已在后台运行，完成后资产会自动归入该企业。可在对应页面查看进度。
            </DialogDescription>
          </DialogHeader>
          {result ? (
            <div className="space-y-2 text-xs">
              <div className="rounded-md border p-2.5">
                <p className="font-medium">ICP 备案查询</p>
                <p className="mt-1 text-muted-foreground">
                  {result.icp_started ? "已发起（后台执行）" : "未发起"}
                  {result.icp_note ? ` — ${result.icp_note}` : ""}
                </p>
              </div>
              <div className="rounded-md border p-2.5">
                <p className="font-medium">
                  子域名枚举{" "}
                  {result.subdomain_created ? (
                    <Badge variant="secondary" className="ml-1">
                      任务 #{result.subdomain_task_id}
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="ml-1">
                      未发起
                    </Badge>
                  )}
                </p>
                <p className="mt-1 text-muted-foreground">
                  {result.subdomain_created
                    ? `目标 ${result.domains.length} 个根域名`
                    : (result.subdomain_error ?? "无")}
                </p>
              </div>
              <div className="rounded-md border p-2.5">
                <p className="font-medium">
                  资产测绘{" "}
                  {result.scan_created ? (
                    <Badge variant="secondary" className="ml-1">
                      任务 #{result.scan_task_id}
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="ml-1">
                      未发起
                    </Badge>
                  )}
                </p>
                <p className="mt-1 text-muted-foreground">
                  {result.scan_created
                    ? `目标 ${result.domains.length} 个域名 + ${result.nets.length} 个网段/IP，只做端口与服务探测，不跑 POC`
                    : (result.scan_error ?? "无")}
                </p>
              </div>
            </div>
          ) : null}
          <DialogFooter>
            <Button size="sm" onClick={() => setOpen(false)}>
              知道了
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

function EditScopeDialog({ company, onSaved }: { company: Company; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [scopeText, setScopeText] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const preservedScopeRules = React.useMemo(() => savedScopeRules(company), [company]);
  const parsedScope = React.useMemo(
    () => parseCompanyScopeText(scopeText, { preservedRules: preservedScopeRules }),
    [preservedScopeRules, scopeText],
  );

  React.useEffect(() => {
    if (!open) return;
    setScopeText(savedScopeText(company));
    setReason("");
  }, [open, company]);

  const submit = async () => {
    if (parsedScope.errors.length > 0) {
      toast.error("请修正无效的资产范围");
      return;
    }
    setBusy(true);
    try {
      const res = await api.updateCompanyScope(company.id, parsedScope.rules, reason);
      const errCount = res.invalid ?? 0;
      if (errCount > 0) toast.warning(`已保存；${errCount} 行无效`);
      else toast.success(`范围已更新，共 ${res.added} 条`);
      showScopeWarnings(res.warnings);
      setOpen(false);
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" className="h-7">
          编辑
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>编辑资产范围 · {company.name}</DialogTitle>
          <DialogDescription>
            编辑后将替换全部现有范围。ICP 精确匹配资产，企业关键词仅作为 Agent 提示。
          </DialogDescription>
        </DialogHeader>
        <FieldGroup className="py-2">
          <ScopeTextEditor
            id={`edit-company-scope-${company.id}`}
            value={scopeText}
            onValueChange={setScopeText}
            parsed={parsedScope}
          />
          <Field>
            <FieldLabel htmlFor="es-reason">归属依据（可选）</FieldLabel>
            <Input
              id="es-reason"
              placeholder="如 证书 / whois / ASN 佐证"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={submit} disabled={busy || parsedScope.errors.length > 0}>
            {busy ? "保存中…" : "覆盖保存"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 追加资产范围弹窗
function AppendScopeDialog({ company, onSaved }: { company: Company; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [scopeText, setScopeText] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const parsedScope = React.useMemo(() => parseCompanyScopeText(scopeText), [scopeText]);

  React.useEffect(() => {
    if (!open) return;
    setScopeText("");
    setReason("");
  }, [open]);

  const submit = async () => {
    if (parsedScope.rules.length === 0) {
      toast.error("请填写要追加的范围");
      return;
    }
    if (parsedScope.errors.length > 0) {
      toast.error("请修正无效的资产范围");
      return;
    }
    setBusy(true);
    try {
      const res = await api.addCompanyScope(company.id, parsedScope.rules, reason);
      const errCount = res.invalid ?? 0;
      if (errCount > 0) toast.warning(`已保存；${errCount} 行无效`);
      else toast.success(`已追加 ${res.added} 条范围`);
      showScopeWarnings(res.warnings);
      setOpen(false);
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" className="h-7">
          追加
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>追加资产范围 · {company.name}</DialogTitle>
          <DialogDescription>新范围会追加到现有范围。ICP 精确匹配资产，企业关键词仅作为 Agent 提示。</DialogDescription>
        </DialogHeader>
        <FieldGroup className="py-2">
          <ScopeTextEditor
            id={`append-company-scope-${company.id}`}
            value={scopeText}
            onValueChange={setScopeText}
            parsed={parsedScope}
          />
          <Field>
            <FieldLabel htmlFor="as-reason">归属依据（可选）</FieldLabel>
            <Input
              id="as-reason"
              placeholder="如 证书 / whois / ASN 佐证"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={submit} disabled={busy || parsedScope.rules.length === 0 || parsedScope.errors.length > 0}>
            {busy ? "保存中…" : "追加"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 选择资产 → POC 漏扫：目标不设上限，父任务 + 每目标子任务，队列默认 4 并发，
// 命中结果落发现并关联资产。
function PocScanDialog({
  open,
  onOpenChange,
  assetIds,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  assetIds: number[];
}) {
  const [pocs, setPocs] = React.useState<POCTemplate[]>([]);
  const [total, setTotal] = React.useState(0);
  const [query, setQuery] = React.useState("");
  const [queryQ, setQueryQ] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [selectedIds, setSelectedIds] = React.useState<Set<number>>(new Set());
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    const t = setTimeout(() => setQueryQ(query.trim()), 300);
    return () => clearTimeout(t);
  }, [query]);

  React.useEffect(() => {
    if (!open) return;
    setLoading(true);
    api
      .pocs({ q: queryQ || undefined, enabled: "true", page: 0, size: 50 })
      .then((r) => {
        setPocs(r.pocs ?? []);
        setTotal(r.total ?? 0);
      })
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setLoading(false));
  }, [open, queryQ]);

  const toggle = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const submit = async () => {
    if (selectedIds.size === 0) {
      toast.error("请至少选择一个 POC");
      return;
    }
    setBusy(true);
    try {
      const resp = await api.scanPocs({ ids: Array.from(selectedIds), asset_ids: assetIds });
      toast.success(`已创建漏扫任务 #${resp.task.id}：${resp.target_count} 个目标排队（并发 ${resp.concurrency}）`);
      setSelectedIds(new Set());
      onOpenChange(false);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>对已选资产执行 POC 漏扫</DialogTitle>
          <DialogDescription>
            已选 {assetIds.length} 个资产。任务目标不设上限，按队列并发慢慢排队；命中结果自动写入发现并关联资产。
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索 POC 名称 / ID / CVE / 标签…"
          />
          <div className="max-h-72 overflow-auto rounded border">
            {loading ? (
              <p className="p-3 text-muted-foreground text-xs">加载中…</p>
            ) : pocs.length === 0 ? (
              <p className="p-3 text-muted-foreground text-xs">没有匹配的已启用 POC</p>
            ) : (
              <Table>
                <TableBody>
                  {pocs.map((p) => (
                    <TableRow key={p.id}>
                      <TableCell className="w-8">
                        <Checkbox checked={selectedIds.has(p.id)} onCheckedChange={() => toggle(p.id)} />
                      </TableCell>
                      <TableCell className="max-w-72 truncate text-xs">{p.name || p.template_id}</TableCell>
                      <TableCell className="w-20 text-xs uppercase">{p.severity}</TableCell>
                      <TableCell className="max-w-40 truncate font-mono text-muted-foreground text-xs">
                        {p.template_id}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>
          <p className="text-muted-foreground text-xs">
            共 {total} 个已启用 POC，当前显示前 {pocs.length} 个；已选 {selectedIds.size} 个。
          </p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={submit} disabled={busy || selectedIds.size === 0}>
            {busy ? "创建中…" : "创建漏扫任务"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function AssetsPage() {
  return (
    <React.Suspense fallback={null}>
      <AssetsContent />
    </React.Suspense>
  );
}
