"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  BugIcon,
  ChevronRightIcon,
  ClockIcon,
  DownloadIcon,
  InfoIcon,
  SearchIcon,
  ShieldAlertIcon,
  Trash2Icon,
  TriangleAlertIcon,
  FileTextIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FindingCaseList } from "@/components/finding-case-list";
import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { statusMeta } from "@/lib/status";
import type {
  ActiveFindingRetest,
  Finding,
  FindingAssetNode,
  FindingCaseListRow,
  FindingGroup,
  FindingStats,
  FindingStatus,
  FindingSystemGroup,
  Severity,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { AssetTree, assetPathOf } from "./_components/asset-tree";
import {
  FINDING_STATUSES,
  type FindingEdit,
  type FindingReport,
  FindingsTable,
  findingRowKey,
  fmtTime,
  isSameFinding,
  SEVERITIES,
  UNASSIGNED_TASK,
} from "./_components/findings-table";

const FINDING_LIST_PREFERENCE_KEY = "jingwei_finding_list_preferences";

// 列表视图:grouped = 按任务 → 系统两级折叠(默认);cases = 按漏洞案例;
// flat = 跨任务平铺大表;asset = 左侧资产树 + 右侧该子树下的发现。
type FindingView = "cases" | "flat" | "grouped" | "asset";

const FINDING_VIEWS: FindingView[] = ["cases", "flat", "grouped", "asset"];

// 资产树的一次性快照。与另外两个视图不同,资产视图不轮询:进入视图、改筛选、
// 或本页改动了发现之后才重新查询。
interface AssetTreeState {
  nodes: FindingAssetNode[];
  findingTotal: number;
  truncated: boolean;
  droppedKinds: string[];
  loaded: boolean;
  loading: boolean;
}

const EMPTY_ASSET_TREE: AssetTreeState = {
  nodes: [],
  findingTotal: 0,
  truncated: false,
  droppedKinds: [],
  loaded: false,
  loading: false,
};

// 分组视图里每个已展开任务组自带一份分页状态,彼此独立。
interface GroupFindingsState {
  caseRows: FindingCaseListRow[];
  items: Finding[];
  total: number;
  page: number;
  pageSize: number;
  loaded: boolean;
  loading: boolean;
}

// 平铺视图的页码单独放 state(而非塞进快照),筛选一变就能连带重置并触发重新加载。
interface FlatFindingsState {
  caseRows: FindingCaseListRow[];
  items: Finding[];
  total: number;
  loaded: boolean;
  loading: boolean;
}

const EMPTY_FLAT_STATE: FlatFindingsState = { caseRows: [], items: [], total: 0, loaded: false, loading: false };

function findingGroupKey(group: FindingGroup) {
  if (group.task_id !== null) return String(group.task_id);
  if (group.scan_task_id != null) return `scan:${group.scan_task_id}`;
  return UNASSIGNED_TASK;
}

// 漏扫分组 key 形如 scan:21;系统桶/明细请求改用 scan_task_id 筛选。
function findingGroupScanTaskId(groupKey: string): string | undefined {
  return groupKey.startsWith("scan:") ? groupKey.slice("scan:".length) : undefined;
}

// 系统行的复合 key(任务 + 系统)。系统 key 自带冒号(host:port),用 NUL 分隔
// 避免和 IPv6 里的 "::" 混淆。
function findingSystemRowKey(taskKey: string, systemKey: string) {
  return `${taskKey}\u0000${systemKey}`;
}

function splitFindingSystemRowKey(key: string): [string, string] {
  const idx = key.indexOf("\u0000");
  return idx < 0 ? [key, ""] : [key.slice(0, idx), key.slice(idx + 1)];
}

// 分组视图中每个已展开任务组的系统桶缓存。
interface GroupSystemsState {
  items: FindingSystemGroup[];
  total: number;
  loaded: boolean;
  loading: boolean;
}

const EMPTY_GROUP_SYSTEMS: GroupSystemsState = { items: [], total: 0, loaded: false, loading: false };

const EMPTY_STATS: FindingStats = {
  total: 0,
  pending: 0,
  confirmed: 0,
  confirmed_critical: 0,
  confirmed_high: 0,
  confirmed_medium: 0,
  confirmed_low: 0,
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  vulnclasses: [],
  tasks: [],
};

export default function FindingsPage() {
  const [view, setView] = React.useState<FindingView>("grouped");
  const [severity, setSeverity] = React.useState<"all" | Severity>("all");
  const [status, setStatus] = React.useState<"all" | FindingStatus>("all");
  const [vulnclass, setVulnclass] = React.useState<string>("all");
  const [task, setTask] = React.useState<string>("all");
  const [sort, setSort] = React.useState<"severity" | "time">("severity");
  const [search, setSearch] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [flat, setFlat] = React.useState<FlatFindingsState>(EMPTY_FLAT_STATE);
  const [flatPage, setFlatPage] = React.useState(1);
  const [flatPageSize, setFlatPageSize] = React.useState(20);
  const [assetTree, setAssetTree] = React.useState<AssetTreeState>(EMPTY_ASSET_TREE);
  const [assetScope, setAssetScope] = React.useState<string | null>(null);
  const [groups, setGroups] = React.useState<FindingGroup[]>([]);
  const [groupTotal, setGroupTotal] = React.useState(0);
  const [expandedGroups, setExpandedGroups] = React.useState<Set<string>>(() => new Set());
  const [expandedSystems, setExpandedSystems] = React.useState<Set<string>>(() => new Set());
  const [groupSystems, setGroupSystems] = React.useState<Record<string, GroupSystemsState>>({});
  // groupFindings 的 key 是「任务 + NUL + 系统」的复合 key,每个系统各自分页。
  const [groupFindings, setGroupFindings] = React.useState<Record<string, GroupFindingsState>>({});
  const [total, setTotal] = React.useState(0);
  const [stats, setStats] = React.useState<FindingStats>(EMPTY_STATS);
  const [statsLoaded, setStatsLoaded] = React.useState(false);
  const [preferencesHydrated, setPreferencesHydrated] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);
  const [deepenFinding, setDeepenFinding] = React.useState<Finding | null>(null);
  const [retestFinding, setRetestFinding] = React.useState<Finding | null>(null);
  const [activeRetests, setActiveRetests] = React.useState<Record<string, ActiveFindingRetest>>({});
  const activeRetestFingerprint = Object.values(activeRetests)
    .map((item) => item.id)
    .join(",");
  const retestRefreshVersion = React.useRef(0);
  const [deepenDescription, setDeepenDescription] = React.useState("");
  const [deepening, setDeepening] = React.useState(false);
  const filterFingerprint = JSON.stringify([severity, status, vulnclass, task, sort, query]);
  const activeFilterFingerprint = React.useRef(filterFingerprint);
  activeFilterFingerprint.current = filterFingerprint;

  // 一个轻量请求覆盖所有行/视图，避免逐行拉取完整复测历史；等待上一轮完成再轮询。
  React.useEffect(() => {
    let disposed = false;
    let failed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function refreshRetests() {
      const version = retestRefreshVersion.current;
      try {
        const rows = await api.activeFindingRetests();
        if (disposed || version !== retestRefreshVersion.current) return;
        setActiveRetests(Object.fromEntries(rows.map((item) => [item.finding_id, item])));
        failed = false;
      } catch (error) {
        if (!disposed && !failed) toast.error(`加载复测状态失败：${(error as Error).message}`);
        failed = true;
      } finally {
        if (!disposed) timer = setTimeout(() => void refreshRetests(), 3000);
      }
    }
    void refreshRetests();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, []);

  React.useEffect(() => {
    const raw = getLocalStorageValue(FINDING_LIST_PREFERENCE_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as {
          view?: unknown;
          severity?: unknown;
          status?: unknown;
          vulnclass?: unknown;
          task?: unknown;
          sort?: unknown;
        };
        if (FINDING_VIEWS.includes(parsed.view as FindingView)) setView(parsed.view as FindingView);
        if (parsed.severity === "all" || SEVERITIES.includes(parsed.severity as Severity)) {
          setSeverity(parsed.severity as "all" | Severity);
        }
        if (parsed.status === "all" || FINDING_STATUSES.includes(parsed.status as FindingStatus)) {
          setStatus(parsed.status as "all" | FindingStatus);
        }
        if (typeof parsed.vulnclass === "string" && parsed.vulnclass) setVulnclass(parsed.vulnclass);
        if (typeof parsed.task === "string" && parsed.task) setTask(parsed.task);
        if (parsed.sort === "severity" || parsed.sort === "time") setSort(parsed.sort);
      } catch {
        // Ignore malformed or legacy preferences and retain the defaults.
      }
    }
    setPreferencesHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!preferencesHydrated) return;
    setLocalStorageValue(
      FINDING_LIST_PREFERENCE_KEY,
      JSON.stringify({ view, severity, status, vulnclass, task, sort }),
    );
  }, [preferencesHydrated, severity, sort, status, task, view, vulnclass]);

  React.useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  // setFindings 同时改写两个视图缓存里的同一条发现,切换视图不会看到过期状态。
  const setFindings = React.useCallback((update: (current: Finding[]) => Finding[]) => {
    function applyUpdate<T extends { items: Finding[]; caseRows: FindingCaseListRow[] }>(current: T): T {
      const items = update(current.items);
      const byId = new Map(items.map((f) => [findingRowKey(f), f]));
      const caseRows = current.caseRows.flatMap((row) => {
        if (row.case) return [row];
        const finding = row.finding ? byId.get(findingRowKey(row.finding)) : undefined;
        return finding ? [{ ...row, finding }] : [];
      });
      return { ...current, items, caseRows };
    }
    setFlat(applyUpdate);
    setGroupFindings((current) => {
      const next: Record<string, GroupFindingsState> = {};
      for (const [key, state] of Object.entries(current)) {
        next[key] = applyUpdate(state);
      }
      return next;
    });
  }, []);

  // 勾选导出:按 finding_id(独立表 id)记选中项,跨页保留。
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());
  // 导出弹窗状态:范围(当前筛选/全部/选中) × 格式(md 单文件/md 分文件 zip/csv/json)。
  const [exportOpen, setExportOpen] = React.useState(false);
  const [exportExternal, setExportExternal] = React.useState(false);
  const [exportScopeNote, setExportScopeNote] = React.useState("");
  const [exportScope, setExportScope] = React.useState<"filtered" | "all" | "selected">("filtered");
  const [exportFormat, setExportFormat] = React.useState<
    "docx" | "md-single" | "md-zip" | "client-md" | "html" | "csv" | "json"
  >("docx");
  const [includeOriginals, setIncludeOriginals] = React.useState(false);
  const [reviewing, setReviewing] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);
  // 批量删除勾选的漏洞:确认弹窗 + 提交中状态(禁用重复提交)。
  const [bulkDeleteOpen, setBulkDeleteOpen] = React.useState(false);
  const [bulkDeleting, setBulkDeleting] = React.useState(false);

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const toggleSelectedPage = React.useCallback((ids: string[], checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        if (checked) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  }, []);

  // 打开导出弹窗时,若有勾选项则默认范围切到「选中」,否则「当前筛选」。
  function openExport() {
    setExportScope(selectedIds.size > 0 ? "selected" : "filtered");
    setExportOpen(true);
  }

  async function doExport() {
    setExporting(true);
    try {
      const result = await api.exportFindings({
        format: exportFormat,
        scope: exportScope,
        audience: exportExternal ? "external" : "internal",
        scopeNote: exportFormat === "client-md" ? exportScopeNote : undefined,
        filters: {
          severity,
          status,
          vulnclass,
          task,
          query,
          sort,
          assetScope: view === "asset" ? (assetScope ?? undefined) : undefined,
        },
        ids: [...selectedIds],
        includeOriginals,
      });
      setExportOpen(false);
      if (exportExternal && result.excluded > 0) {
        toast.success(`已下载对外版导出，并排除 ${result.excluded} 条未确认/已撤销条目`);
      } else {
        toast.success("已下载导出文件，并保存到工作区 reports/ 目录");
      }
    } catch (e) {
      toast.error(`导出失败：${(e as Error).message}`);
    } finally {
      setExporting(false);
    }
  }

  const flatRequest = React.useRef(0);
  const assetTreeRequest = React.useRef(0);
  const groupRequests = React.useRef<Record<string, number>>({});
  const groupsRequest = React.useRef(0);
  const systemRequests = React.useRef<Record<string, number>>({});
  const flatStateRef = React.useRef(flat);
  const expandedGroupsRef = React.useRef(expandedGroups);
  const expandedSystemsRef = React.useRef(expandedSystems);
  const groupSystemsRef = React.useRef(groupSystems);
  const groupFindingsRef = React.useRef(groupFindings);
  const visibleGroupKeysRef = React.useRef<Set<string>>(new Set());
  flatStateRef.current = flat;
  expandedGroupsRef.current = expandedGroups;
  expandedSystemsRef.current = expandedSystems;
  groupSystemsRef.current = groupSystems;
  groupFindingsRef.current = groupFindings;
  visibleGroupKeysRef.current = new Set(groups.map(findingGroupKey));

  // 资产视图右侧列表 = 平铺列表 + 选中子树的筛选,所以两个视图共用一份列表状态。
  const activeAssetScope = view === "asset" ? assetScope : null;

  // loadFlat 拉取平铺视图的当前页;task 筛选交给后端,与分组视图共用同一批筛选条件。
  const loadFlat = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++flatRequest.current;
    setFlat((current) => ({ ...current, loading: true }));
    try {
      const result = await api.findingCases(
        {
          page: flatPage,
          pageSize: flatPageSize,
          severity,
          status,
          vulnclass,
          task,
          query,
          sort,
          assetScope: activeAssetScope ?? undefined,
        },
        true,
      );
      if (request !== flatRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setFlat({
        caseRows: result.items,
        items: result.items.flatMap((row) => (row.finding ? [row.finding] : [])),
        total: result.total,
        loaded: true,
        loading: false,
      });
    } catch {
      if (request !== flatRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      // Polling keeps the last successful snapshot visible.
      setFlat((current) => ({ ...current, loading: false }));
    }
  }, [activeAssetScope, filterFingerprint, flatPage, flatPageSize, severity, status, vulnclass, task, query, sort]);

  // loadAssetTree 取整棵资产树。树不随选中节点变化(否则选一下就塌成一条链),
  // 所以这里不带 assetScope。
  const loadAssetTree = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++assetTreeRequest.current;
    setAssetTree((current) => ({ ...current, loading: true }));
    try {
      const result = await api.findingAssetTree({ severity, status, vulnclass, task, query, sort });
      if (request !== assetTreeRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setAssetTree({
        nodes: result.nodes ?? [],
        findingTotal: result.finding_total ?? 0,
        truncated: Boolean(result.truncated),
        droppedKinds: result.dropped_kinds ?? [],
        loaded: true,
        loading: false,
      });
    } catch (e) {
      if (request !== assetTreeRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setAssetTree((current) => ({ ...current, loading: false }));
      toast.error(`资产树加载失败：${(e as Error).message}`);
    }
  }, [filterFingerprint, severity, status, vulnclass, task, query, sort]);

  const refreshGroups = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++groupsRequest.current;
    try {
      const result = await api.findingGroups({
        page,
        pageSize,
        severity,
        status,
        vulnclass,
        task,
        query,
        sort,
      });
      if (request !== groupsRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setGroups(result.items);
      setGroupTotal(result.total);
      setTotal(result.finding_total);
    } catch {
      // Polling keeps the last successful snapshot visible.
    }
  }, [filterFingerprint, page, pageSize, severity, status, vulnclass, task, query, sort]);

  // loadSystems 拉取某个任务下的系统桶;系统数量通常远小于漏洞数,一次取够。
  const loadSystems = React.useCallback(
    async (taskKey: string) => {
      const request = (systemRequests.current[taskKey] ?? 0) + 1;
      const requestFilter = filterFingerprint;
      if (activeFilterFingerprint.current !== requestFilter) return;
      systemRequests.current[taskKey] = request;
      setGroupSystems((current) => ({
        ...current,
        [taskKey]: {
          items: current[taskKey]?.items ?? [],
          total: current[taskKey]?.total ?? 0,
          loaded: current[taskKey]?.loaded ?? false,
          loading: true,
        },
      }));
      try {
        const scanTaskId = findingGroupScanTaskId(taskKey);
        const result = await api.findingSystems({
          page: 1,
          pageSize: 200,
          severity,
          status,
          vulnclass,
          task: scanTaskId ? undefined : taskKey,
          scanTaskId,
          query,
          sort,
        });
        if (systemRequests.current[taskKey] !== request || activeFilterFingerprint.current !== requestFilter) return;
        setGroupSystems((current) => ({
          ...current,
          [taskKey]: { items: result.items, total: result.total, loaded: true, loading: false },
        }));
      } catch {
        if (systemRequests.current[taskKey] !== request || activeFilterFingerprint.current !== requestFilter) return;
        setGroupSystems((current) => ({
          ...current,
          [taskKey]: { ...(current[taskKey] ?? EMPTY_GROUP_SYSTEMS), loading: false },
        }));
      }
    },
    [filterFingerprint, severity, status, vulnclass, query, sort],
  );

  const loadGroup = React.useCallback(
    async (taskKey: string, systemKey: string, groupPage: number, groupPageSize: number) => {
      const key = findingSystemRowKey(taskKey, systemKey);
      const request = (groupRequests.current[key] ?? 0) + 1;
      const requestFilter = filterFingerprint;
      if (activeFilterFingerprint.current !== requestFilter) return;
      groupRequests.current[key] = request;
      setGroupFindings((current) => ({
        ...current,
        [key]: {
          caseRows: current[key]?.caseRows ?? [],
          items: current[key]?.items ?? [],
          total: current[key]?.total ?? 0,
          page: groupPage,
          pageSize: groupPageSize,
          loaded: current[key]?.loaded ?? false,
          loading: true,
        },
      }));
      try {
        const scanTaskId = findingGroupScanTaskId(taskKey);
        const result = await api.findingCases(
          {
            page: groupPage,
            pageSize: groupPageSize,
            severity,
            status,
            vulnclass,
            task: scanTaskId ? undefined : taskKey,
            scanTaskId,
            system: systemKey,
            query,
            sort,
          },
          true,
        );
        if (groupRequests.current[key] !== request || activeFilterFingerprint.current !== requestFilter) return;
        setGroupFindings((current) => ({
          ...current,
          [key]: {
            caseRows: result.items,
            items: result.items.flatMap((row) => (row.finding ? [row.finding] : [])),
            total: result.total,
            page: result.page,
            pageSize: result.page_size,
            loaded: true,
            loading: false,
          },
        }));
      } catch {
        if (groupRequests.current[key] !== request || activeFilterFingerprint.current !== requestFilter) return;
        setGroupFindings((current) => ({
          ...current,
          [key]: {
            ...(current[key] ?? {
              caseRows: [],
              items: [],
              total: 0,
              page: groupPage,
              pageSize: groupPageSize,
              loaded: false,
            }),
            loading: false,
          },
        }));
      }
    },
    [filterFingerprint, severity, status, vulnclass, query, sort],
  );

  React.useEffect(() => {
    for (const [key, state] of Object.entries(groupFindings)) {
      if (!state.loaded || state.loading) continue;
      const lastPage = Math.max(1, Math.ceil(state.total / state.pageSize));
      if (state.page > lastPage) {
        const [taskKey, systemKey] = splitFindingSystemRowKey(key);
        void loadGroup(taskKey, systemKey, lastPage, state.pageSize);
      }
    }
  }, [groupFindings, loadGroup]);

  const toggleGroup = React.useCallback(
    (key: string) => {
      const opening = !expandedGroups.has(key);
      const next = new Set(expandedGroups);
      if (opening) next.add(key);
      else next.delete(key);
      setExpandedGroups(next);
      const systems = groupSystems[key];
      if (opening && !systems?.loaded && !systems?.loading) {
        void loadSystems(key);
      }
    },
    [expandedGroups, groupSystems, loadSystems],
  );

  const toggleSystem = React.useCallback(
    (taskKey: string, systemKey: string) => {
      const key = findingSystemRowKey(taskKey, systemKey);
      const opening = !expandedSystems.has(key);
      const next = new Set(expandedSystems);
      if (opening) next.add(key);
      else next.delete(key);
      setExpandedSystems(next);
      const state = groupFindings[key];
      if (opening && !state?.loaded && !state?.loading) {
        void loadGroup(taskKey, systemKey, state?.page ?? 1, state?.pageSize ?? 10);
      }
    },
    [expandedSystems, groupFindings, loadGroup],
  );

  // 行内改动后刷新当前视图:平铺视图重拉当前页,分组视图刷组头 + 该发现所在的组。
  const refreshAfterMutation = React.useCallback(
    (finding: Finding, removed = false) => {
      if (view === "asset") {
        // 资产视图不轮询,所以改完要顺带把树的计数也重新算一次。
        void loadFlat();
        void loadAssetTree();
        return;
      }
      if (view === "flat") {
        // 删空最后一页时,页码由越界修正 effect 回退并连带重新加载。
        void loadFlat();
        return;
      }
      void refreshGroups();
      if (finding.task_id) {
        const taskKey = finding.task_id;
        if (expandedGroupsRef.current.has(taskKey)) void loadSystems(taskKey);
        for (const [rowKey, state] of Object.entries(groupFindingsRef.current)) {
          const [task, system] = splitFindingSystemRowKey(rowKey);
          if (task !== taskKey || !state.loaded) continue;
          const nextTotal = Math.max(0, state.total - (removed ? 1 : 0));
          const lastPage = Math.max(1, Math.ceil(nextTotal / state.pageSize));
          void loadGroup(task, system, Math.min(state.page, lastPage), state.pageSize);
        }
      } else {
        // 漏扫发现没有 Agent task_id(来源在 scan_task_results),前端 DTO 也
        // 不带 scan_task_id;刷新所有已展开组,避免把改动落到错误的系统桶。
        for (const key of expandedGroupsRef.current) {
          if (!visibleGroupKeysRef.current.has(key)) continue;
          if (groupSystemsRef.current[key]?.loaded) void loadSystems(key);
        }
        for (const [rowKey, state] of Object.entries(groupFindingsRef.current)) {
          if (!state.loaded) continue;
          const [task, system] = splitFindingSystemRowKey(rowKey);
          if (!visibleGroupKeysRef.current.has(task)) continue;
          const nextTotal = Math.max(0, state.total - (removed ? 1 : 0));
          const lastPage = Math.max(1, Math.ceil(nextTotal / state.pageSize));
          void loadGroup(task, system, Math.min(state.page, lastPage), state.pageSize);
        }
      }
    },
    [loadAssetTree, loadFlat, loadGroup, loadSystems, refreshGroups, view],
  );

  // Reset every view's pagination and expansion when a shared finding filter changes.
  React.useEffect(() => {
    void filterFingerprint;
    setPage(1);
    setExpanded(null);
    setExpandedGroups(new Set());
    setExpandedSystems(new Set());
    setGroupSystems({});
    setGroupFindings({});
    setFlatPage(1);
    setFlat(EMPTY_FLAT_STATE);
    // 筛选变了树也会变,原先选中的节点可能已经不在树里,退回「全部资产」。
    setAssetScope(null);
    setAssetTree(EMPTY_ASSET_TREE);
  }, [filterFingerprint]);

  // 换资产节点等于换了一份结果集,回到第一页。
  React.useEffect(() => {
    void assetScope;
    setFlatPage(1);
  }, [assetScope]);

  // 资产树只在进入视图 / 筛选变化时查一次(以及本页改动发现后由
  // refreshAfterMutation 主动重拉),不做轮询。
  React.useEffect(() => {
    if (!preferencesHydrated || view !== "asset") return;
    void activeRetestFingerprint; // 复测结束可能改变状态筛选下的资产计数。
    void loadAssetTree();
  }, [activeRetestFingerprint, loadAssetTree, preferencesHydrated, view]);

  // 只轮询当前视图:平铺视图刷当前页,分组视图刷组头与每个已展开的组(其分页彼此独立)。
  // 资产视图只查一次(见下面的 return),它的左树是导航结构,没必要每 5 秒重算。
  // 等偏好水合后再发首个请求,否则会先按默认视图/筛选白拉一次。
  React.useEffect(() => {
    if (!preferencesHydrated) return;
    void activeRetestFingerprint; // 包括不定时轮询的资产视图，也在复测结束后刷新处置状态。
    const refresh = () => {
      if (view === "flat" || view === "asset") {
        if (!flatStateRef.current.loading) void loadFlat();
        return;
      }
      void refreshGroups();
      for (const key of expandedGroupsRef.current) {
        if (!visibleGroupKeysRef.current.has(key)) continue;
        const systems = groupSystemsRef.current[key];
        if (systems?.loaded && !systems.loading) void loadSystems(key);
      }
      for (const rowKey of expandedSystemsRef.current) {
        const [taskKey, systemKey] = splitFindingSystemRowKey(rowKey);
        if (!visibleGroupKeysRef.current.has(taskKey)) continue;
        const state = groupFindingsRef.current[rowKey];
        if (state?.loaded && !state.loading) void loadGroup(taskKey, systemKey, state.page, state.pageSize);
      }
    };
    refresh();
    if (view === "asset") return;
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [activeRetestFingerprint, loadFlat, loadGroup, loadSystems, preferencesHydrated, refreshGroups, view]);

  React.useEffect(() => {
    const lastPage = Math.max(1, Math.ceil(groupTotal / pageSize));
    if (page > lastPage) setPage(lastPage);
  }, [groupTotal, page, pageSize]);

  React.useEffect(() => {
    if (!flat.loaded) return;
    const lastPage = Math.max(1, Math.ceil(flat.total / flatPageSize));
    if (flatPage > lastPage) setFlatPage(lastPage);
  }, [flat.loaded, flat.total, flatPage, flatPageSize]);

  // Whole-table aggregates (stat cards + vuln-class options) — independent of the
  // current page, so they stay exact.
  React.useEffect(() => {
    let alive = true;
    const load = () => {
      api
        .findingStats()
        .then((s) => {
          if (alive) {
            setStats(s);
            setStatsLoaded(true);
          }
        })
        .catch(() => {
          // Keep the previous aggregate snapshot until the next poll.
        });
    };
    load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  React.useEffect(() => {
    if (!statsLoaded) return;
    if (vulnclass !== "all" && !stats.vulnclasses.includes(vulnclass)) setVulnclass("all");
    if (
      task !== "all" &&
      task !== UNASSIGNED_TASK &&
      !(stats.tasks ?? []).some((option) => String(option.id) === task)
    ) {
      setTask("all");
    }
  }, [stats, statsLoaded, task, vulnclass]);

  // updateStatus optimistically flips one finding's triage state, reverting on error.
  const updateStatus = React.useCallback(
    async (f: Finding, next: FindingStatus) => {
      if (!f.finding_id || next === f.status) return;
      const prev = f.status;
      setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, status: next } : x)));
      try {
        await api.setFindingStatus(f.finding_id, next);
        toast.success(`已标记为「${statusMeta("finding", next).label}」`);
        // refresh stat cards (pending count) and drop the row if it no longer matches the status filter
        api
          .findingStats()
          .then(setStats)
          .catch(() => {
            // The row update remains valid even if the aggregate refresh fails.
          });
        if (status !== "all" && next !== status) {
          setFindings((cur) => cur.filter((x) => !isSameFinding(x, f)));
          setTotal((t) => Math.max(0, t - 1));
          setFlat((cur) => ({ ...cur, total: Math.max(0, cur.total - 1) }));
        }
        refreshAfterMutation(f);
      } catch (e) {
        setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, status: prev } : x)));
        toast.error(`更新失败：${(e as Error).message}`);
      }
    },
    [refreshAfterMutation, setFindings, status],
  );

  // 行内展开的详细报告缓存按全局稳定行键存。report 是大段 Markdown,列表查询不带它,
  // 故展开时才按 finding_id 单独拉取一次;done 且文本为空 = 该漏洞暂无报告。
  const [reports, setReports] = React.useState<Record<string, FindingReport>>({});

  // 行内可编辑缓冲:当前展开行的名称/类别/严重等级,展开时用该行数据初始化,收起清空。
  // 单行展开,故一份缓冲即可。
  const [edit, setEdit] = React.useState<FindingEdit | null>(null);
  const [saving, setSaving] = React.useState(false);

  // toggle 展开/收起一行;新展开时初始化编辑缓冲,并(尚未取过时)按 finding_id 拉一次报告缓存。
  const toggleRow = React.useCallback(
    (f: Finding) => {
      const key = findingRowKey(f);
      const willOpen = expanded !== key;
      setExpanded(willOpen ? key : null);
      if (!willOpen) {
        setEdit(null);
        return;
      }
      setEdit({ name: f.name ?? "", vulnclass: f.vulnclass, severity: f.severity });
      if (!f.finding_id || reports[key]) return;
      const fid = f.finding_id;
      setReports((r) => ({ ...r, [key]: { status: "loading", text: "" } }));
      api
        .getFinding(fid)
        .then((full) => setReports((r) => ({ ...r, [key]: { status: "done", text: full.report ?? "" } })))
        .catch(() => setReports((r) => ({ ...r, [key]: { status: "error", text: "" } })));
    },
    [expanded, reports],
  );

  // saveEdit 保存当前展开行的名称/类别/严重等级,回写本地列表并刷新统计(类别下拉/严重计数可能变)。
  const saveEdit = React.useCallback(
    async (f: Finding) => {
      if (!f.finding_id || !edit) return;
      setSaving(true);
      try {
        const updated = await api.updateFinding(f.finding_id, {
          name: edit.name.trim(),
          vulnclass: edit.vulnclass.trim(),
          severity: edit.severity,
        });
        setFindings((cur) =>
          cur.map((x) =>
            isSameFinding(x, f)
              ? { ...x, name: updated.name, vulnclass: updated.vulnclass, severity: updated.severity }
              : x,
          ),
        );
        toast.success("已保存");
        api
          .findingStats()
          .then(setStats)
          .catch(() => {
            // The edit remains valid even if the aggregate refresh fails.
          });
        refreshAfterMutation(f);
      } catch (e) {
        toast.error(`保存失败：${(e as Error).message}`);
      } finally {
        setSaving(false);
      }
    },
    [edit, refreshAfterMutation, setFindings],
  );

  // deleteFinding 删除一个漏洞(需二次确认):删成功后从列表移除、收起行、刷新统计。
  const deleteFinding = React.useCallback(
    async (f: Finding) => {
      if (!f.finding_id) return;
      try {
        await api.deleteFinding(f.finding_id);
        setFindings((cur) => cur.filter((x) => !isSameFinding(x, f)));
        setSelectedIds((current) => {
          const next = new Set(current);
          next.delete(f.finding_id as string);
          return next;
        });
        setTotal((t) => Math.max(0, t - 1));
        setFlat((cur) => ({ ...cur, total: Math.max(0, cur.total - 1) }));
        const rowKey = findingRowKey(f);
        setExpanded((cur) => (cur === rowKey ? null : cur));
        toast.success("已删除漏洞");
        api
          .findingStats()
          .then(setStats)
          .catch(() => {
            // The deletion remains valid even if the aggregate refresh fails.
          });
        refreshAfterMutation(f, true);
      } catch (e) {
        toast.error(`删除失败：${(e as Error).message}`);
      }
    },
    [refreshAfterMutation, setFindings],
  );

  // deleteSelectedFindings 批量删除勾选的漏洞:后端一个事务删完(含来源探索节点),
  // 前端清空勾选并按当前视图重拉列表与统计。案例视图自带轮询,无需额外刷新。
  const deleteSelectedFindings = React.useCallback(async () => {
    const ids = [...selectedIds];
    if (ids.length === 0 || bulkDeleting) return;
    setBulkDeleting(true);
    try {
      const res = await api.deleteFindingsBatch(ids);
      setSelectedIds(new Set());
      setBulkDeleteOpen(false);
      toast.success(`已删除 ${res.deleted} 条漏洞`);
      api
        .findingStats()
        .then(setStats)
        .catch(() => {
          // The deletion stands even if the aggregate refresh fails.
        });
      if (view === "flat" || view === "asset") void loadFlat();
      if (view === "asset") void loadAssetTree();
      if (view === "grouped") {
        void refreshGroups();
        for (const key of expandedGroupsRef.current) void loadSystems(key);
        for (const rowKey of expandedSystemsRef.current) {
          const [taskKey, systemKey] = splitFindingSystemRowKey(rowKey);
          const state = groupFindingsRef.current[rowKey];
          if (state?.loaded) void loadGroup(taskKey, systemKey, state.page, state.pageSize);
        }
      }
    } catch (e) {
      toast.error(`批量删除失败：${(e as Error).message}`);
    } finally {
      setBulkDeleting(false);
    }
  }, [bulkDeleting, loadAssetTree, loadFlat, loadGroup, loadSystems, refreshGroups, selectedIds, view]);

  const openDeepen = React.useCallback((f: Finding) => {
    setDeepenFinding(f);
    setDeepenDescription("");
  }, []);

  async function submitDeepen() {
    if (!deepenFinding?.finding_id || !deepenDescription.trim() || deepening) return;
    setDeepening(true);
    try {
      const result = await api.deepenFinding(deepenFinding.finding_id, deepenDescription.trim());
      toast.success(
        result.queued
          ? `深入意图 #${result.intent_id} 已进入任务队列`
          : `已创建高优先级 Worker 意图 #${result.intent_id}`,
      );
      refreshAfterMutation(deepenFinding);
      setDeepenFinding(null);
      setDeepenDescription("");
    } catch (error) {
      toast.error(`提交失败：${(error as Error).message}`);
    } finally {
      setDeepening(false);
    }
  }

  const statCards = [
    { label: "独立漏洞", value: stats.distinct?.total ?? stats.total, icon: BugIcon },
    { label: "上报记录", value: stats.total, tone: "text-amber-500", icon: ClockIcon },
    { label: "严重", value: stats.distinct?.critical ?? stats.critical, tone: "text-rose-600", icon: ShieldAlertIcon },
    { label: "高危", value: stats.distinct?.high ?? stats.high, tone: "text-red-500", icon: TriangleAlertIcon },
    { label: "中危", value: stats.distinct?.medium ?? stats.medium, tone: "text-amber-500", icon: TriangleAlertIcon },
    { label: "低危", value: stats.distinct?.low ?? stats.low, tone: "text-slate-500", icon: InfoIcon },
  ];

  // 导出弹窗里「当前筛选」的条数:两个视图的筛选一致,只是统计口径来源不同。
  // 平铺与资产视图共用 flat 列表状态,分组视图的口径来自组接口的 finding_total。
  const [caseTotal, setCaseTotal] = React.useState(0);
  const filteredTotal = view === "cases" ? caseTotal : view === "grouped" ? total : flat.total;
  const assetPath = React.useMemo(
    () => (view === "asset" ? assetPathOf(assetTree.nodes, assetScope) : []),
    [assetScope, assetTree.nodes, view],
  );

  const rowProps = {
    selectedIds,
    onToggleSelected: toggleSelected,
    onToggleSelectedPage: toggleSelectedPage,
    expandedKey: expanded,
    onToggleRow: toggleRow,
    reports,
    edit,
    onEditChange: setEdit,
    saving,
    onSave: saveEdit,
    onStatusChange: updateStatus,
    onRetest: setRetestFinding,
    activeRetests,
    onDeepen: openDeepen,
    onDelete: deleteFinding,
  };

  // 平铺视图与资产视图右侧是同一张表 + 同一份分页,只是筛选条件不同。
  const flatListCard = (
    <Card className="gap-0 py-0">
      <CardContent className="px-0">
        {flat.loading && !flat.loaded ? (
          <div className="flex min-h-36 items-center justify-center">
            <Spinner />
          </div>
        ) : (
          <>
            <FindingsTable
              items={flat.items}
              caseRows={flat.caseRows}
              presentation={view === "asset" ? "asset" : "records"}
              selectAllLabel="选择当前页全部"
              {...rowProps}
            />
            <TablePagination
              page={flatPage}
              pageSize={flatPageSize}
              total={flat.total}
              onPageChange={setFlatPage}
              onPageSizeChange={(nextSize) => {
                setFlatPageSize(nextSize);
                setFlatPage(1);
              }}
              pageSizeOptions={[10, 20, 50, 100, 200]}
            />
          </>
        )}
      </CardContent>
    </Card>
  );

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">发现</h1>
          <p className="text-muted-foreground text-sm">跨任务漏洞汇总</p>
        </div>
        <Tabs value={view} onValueChange={(v) => setView(v as FindingView)}>
          <TabsList>
            <TabsTrigger value="cases">按漏洞</TabsTrigger>
            <TabsTrigger value="flat">原始上报</TabsTrigger>
            <TabsTrigger value="grouped">按任务/系统</TabsTrigger>
            <TabsTrigger value="asset">按资产</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
          {statCards.map((stat) => {
            const StatIcon = stat.icon;
            return (
              <Card key={stat.label} className="gap-1 py-4">
                <CardHeader className="px-4">
                  <CardDescription>{stat.label}</CardDescription>
                  <CardTitle className={cn("flex items-center gap-2 text-2xl tabular-nums", stat.tone)}>
                    <StatIcon className="size-5" aria-hidden="true" />
                    {stat.value}
                  </CardTitle>
                </CardHeader>
              </Card>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <InputGroup className="w-full sm:w-72">
            <InputGroupInput
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="检索漏洞内容"
              aria-label="检索漏洞内容"
            />
            <InputGroupAddon>
              <SearchIcon aria-hidden="true" />
            </InputGroupAddon>
          </InputGroup>

          <ToggleGroup
            type="single"
            value={severity}
            onValueChange={(value) => value && setSeverity(value as "all" | Severity)}
            variant="outline"
            size="sm"
            spacing={0}
          >
            {(
              [
                ["all", "全部"],
                ["critical", "严重"],
                ["high", "高危"],
                ["medium", "中危"],
                ["low", "低危"],
              ] as const
            ).map(([val, label]) => (
              <ToggleGroupItem key={val} value={val} aria-label={`按${label}等级筛选`}>
                {label}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>

          <Select value={status} onValueChange={(v) => setStatus(v as "all" | FindingStatus)}>
            <SelectTrigger size="sm" className="w-32">
              <SelectValue placeholder="状态" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部状态</SelectItem>
              {FINDING_STATUSES.map((st) => (
                <SelectItem key={st} value={st}>
                  {statusMeta("finding", st).label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select value={vulnclass} onValueChange={setVulnclass}>
            <SelectTrigger size="sm" className="w-40">
              <SelectValue placeholder="漏洞类型" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部类型</SelectItem>
              {stats.vulnclasses.map((vc) => (
                <SelectItem key={vc} value={vc}>
                  {vc}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select value={task} onValueChange={setTask}>
            <SelectTrigger size="sm" className="w-48">
              <SelectValue placeholder="任务" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部任务</SelectItem>
              <SelectItem value={UNASSIGNED_TASK}>未关联 / 任务已删除</SelectItem>
              {(stats.tasks ?? []).map((t) => {
                const id = String(t.id);
                const label = t.name || t.description || `任务 #${id}（已删除）`;
                return (
                  <SelectItem key={id} value={id}>
                    <span className="flex w-full items-center gap-2">
                      <span className="max-w-[14rem] truncate" title={label}>
                        {label}
                      </span>
                      <span className="inline-flex items-center gap-1 text-muted-foreground tabular-nums">
                        <BugIcon className="size-3.5" aria-hidden="true" />
                        {t.count}
                      </span>
                    </span>
                  </SelectItem>
                );
              })}
            </SelectContent>
          </Select>

          <Select value={sort} onValueChange={(v) => setSort(v as "severity" | "time")}>
            <SelectTrigger size="sm" className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="severity">按严重度</SelectItem>
              <SelectItem value="time">按时间</SelectItem>
            </SelectContent>
          </Select>

          <div className="ml-auto flex items-center gap-3">
            {selectedIds.size > 0 && (
              <>
                <span className="text-xs text-muted-foreground tabular-nums">已选 {selectedIds.size} 条</span>
                <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
                  取消选择
                </Button>
              </>
            )}
            <Button
              size="sm"
              variant="outline"
              disabled={reviewing || selectedIds.size === 0}
              onClick={async () => {
                setReviewing(true);
                try {
                  await api.reviewFindingCases([...selectedIds]);
                  toast.success("已提交整理，按任务分别执行");
                } catch (e) {
                  toast.error((e as Error).message);
                } finally {
                  setReviewing(false);
                }
              }}
            >
              {reviewing ? <Spinner /> : null}整理所选（{selectedIds.size}）
            </Button>
            {selectedIds.size > 0 && (
              <AlertDialog open={bulkDeleteOpen} onOpenChange={setBulkDeleteOpen}>
                <AlertDialogTrigger asChild>
                  <Button size="sm" variant="outline" className="text-destructive hover:text-destructive">
                    <Trash2Icon /> 删除所选
                  </Button>
                </AlertDialogTrigger>
                <AlertDialogContent>
                  <AlertDialogHeader>
                    <AlertDialogTitle>确认删除所选 {selectedIds.size} 条漏洞？</AlertDialogTitle>
                    <AlertDialogDescription>
                      这些漏洞将被永久删除，同时从发现列表、任务发现 Tab、探索图与所属漏洞案例中移除，此操作不可撤销。
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogCancel disabled={bulkDeleting}>取消</AlertDialogCancel>
                    <AlertDialogAction
                      variant="destructive"
                      disabled={bulkDeleting}
                      onClick={(event) => {
                        event.preventDefault();
                        void deleteSelectedFindings();
                      }}
                    >
                      {bulkDeleting && <Spinner data-icon="inline-start" />}
                      {bulkDeleting ? "删除中…" : `删除 ${selectedIds.size} 条`}
                    </AlertDialogAction>
                  </AlertDialogFooter>
                </AlertDialogContent>
              </AlertDialog>
            )}
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                if (selectedIds.size === 0) {
                  toast.error("请先勾选要纳入报告的漏洞");
                  return;
                }
                const ids = [...selectedIds].join(",");
                window.location.href = `/function/vuln-report?create=1&ids=${ids}`;
              }}
            >
              <FileTextIcon /> 导出到报告
            </Button>
            <Button size="sm" variant="outline" onClick={openExport}>
              <DownloadIcon /> 导出
            </Button>
          </div>
        </div>

        {view === "flat" && flatListCard}

        {view === "asset" && (
          <div className="grid min-h-0 items-start gap-4 lg:grid-cols-[20rem_minmax(0,1fr)] xl:grid-cols-[24rem_minmax(0,1fr)]">
            <Card className="gap-0 py-3 lg:sticky lg:top-4">
              <CardContent className="flex flex-col px-3">
                {assetTree.loading && !assetTree.loaded ? (
                  <div className="flex min-h-36 items-center justify-center">
                    <Spinner />
                  </div>
                ) : (
                  <AssetTree
                    nodes={assetTree.nodes}
                    selected={assetScope}
                    onSelect={setAssetScope}
                    loading={assetTree.loading}
                    truncated={assetTree.truncated}
                    droppedKinds={assetTree.droppedKinds}
                    findingTotal={assetTree.findingTotal}
                    onRefresh={() => void loadAssetTree()}
                  />
                )}
              </CardContent>
            </Card>
            <div className="flex min-w-0 flex-col gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-1 text-sm text-muted-foreground">
                <button
                  type="button"
                  className={cn("hover:text-foreground", assetScope === null && "font-medium text-foreground")}
                  onClick={() => setAssetScope(null)}
                >
                  全部资产
                </button>
                {assetPath.map((node) => (
                  <React.Fragment key={node.key}>
                    <ChevronRightIcon className="size-3.5 shrink-0" aria-hidden="true" />
                    <button
                      type="button"
                      className={cn(
                        "max-w-[16rem] truncate hover:text-foreground",
                        node.key === assetScope && "font-medium text-foreground",
                      )}
                      title={node.label}
                      onClick={() => setAssetScope(node.key)}
                    >
                      {node.display}
                    </button>
                  </React.Fragment>
                ))}
                <span className="ml-auto shrink-0 text-xs tabular-nums">共 {flat.total} 条</span>
              </div>
              {flatListCard}
            </div>
          </div>
        )}

        {view === "cases" && (
          <FindingCaseList
            onTotal={setCaseTotal}
            query={{ severity, status, vulnclass, task, query, sort }}
            selectedIds={selectedIds}
            onSelect={toggleSelected}
          />
        )}
        {view === "grouped" && (
          <div className="flex flex-col gap-3">
            {groups.map((group) => {
              const key = findingGroupKey(group);
              const groupOpen = expandedGroups.has(key);
              const systems = groupSystems[key] ?? EMPTY_GROUP_SYSTEMS;
              return (
                <Card key={key} className="gap-0 py-0">
                  <CardHeader className="px-4 py-3">
                    <div className="flex min-w-0 flex-wrap items-center gap-3">
                      <button
                        type="button"
                        className="flex min-w-0 flex-1 items-center gap-3 text-left"
                        aria-expanded={groupOpen}
                        onClick={() => toggleGroup(key)}
                      >
                        <ChevronRightIcon
                          className={cn(
                            "size-4 shrink-0 text-muted-foreground transition-transform",
                            groupOpen && "rotate-90",
                          )}
                        />
                        <div className="flex min-w-0 flex-col gap-1">
                          <CardTitle className="truncate text-sm">
                            {group.task_id !== null
                              ? group.task_name
                                ? `${group.task_name}（任务 #${group.task_id}）`
                                : `任务 #${group.task_id}`
                              : group.scan_task_id != null
                                ? group.scan_task_name
                                  ? `${group.scan_task_name}（漏扫任务 #${group.scan_task_id}）`
                                  : `漏扫任务 #${group.scan_task_id}`
                                : "未关联 / 任务已删除"}
                          </CardTitle>
                          <CardDescription className="truncate" title={group.task_description}>
                            {group.task_description ||
                              (group.scan_task_id != null ? "无 LLM 自动化漏洞扫描" : "来源任务不可用")}
                          </CardDescription>
                        </div>
                      </button>
                      <div className="flex flex-wrap items-center gap-2">
                        {group.task_status && <StatusBadge domain="task" value={group.task_status} dot />}
                        {SEVERITIES.map((level) => {
                          const count = group[level];
                          if (count === 0) return null;
                          return (
                            <span key={level} className="inline-flex items-center gap-1">
                              <StatusBadge domain="severity" value={level} dot />
                              <span className="text-xs tabular-nums text-muted-foreground">{count}</span>
                            </span>
                          );
                        })}
                        <span className="text-xs tabular-nums text-muted-foreground">
                          {group.count} 条 · {fmtTime(group.last_found_at)}
                        </span>
                        {group.task_id !== null && (
                          <Button size="icon-sm" variant="ghost" asChild>
                            <Link
                              href={`/function/tasks/detail?id=${group.task_id}`}
                              aria-label={`查看任务 #${group.task_id}`}
                            >
                              <ArrowUpRightIcon />
                            </Link>
                          </Button>
                        )}
                        {group.task_id === null && group.scan_task_id != null && (
                          <Button size="icon-sm" variant="ghost" asChild>
                            <Link href="/function/scans" aria-label={`查看漏扫任务 #${group.scan_task_id}`}>
                              <ArrowUpRightIcon />
                            </Link>
                          </Button>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  {groupOpen && (
                    <CardContent className="px-0">
                      {systems.loading && !systems.loaded ? (
                        <div className="flex min-h-24 items-center justify-center border-t">
                          <Spinner />
                        </div>
                      ) : systems.items.length === 0 ? (
                        <div className="border-t px-4 py-6 text-center text-sm text-muted-foreground">
                          该任务下没有匹配的系统。
                        </div>
                      ) : (
                        <>
                          <div className="flex items-center justify-between border-t px-4 py-2 text-xs text-muted-foreground">
                            <span>按系统（host:port）</span>
                            <span className="tabular-nums">
                              {systems.items.length}
                              {systems.total > systems.items.length ? ` / ${systems.total}` : ""} 个系统
                            </span>
                          </div>
                          {systems.items.map((system) => {
                            const rowKey = findingSystemRowKey(key, system.system);
                            const systemOpen = expandedSystems.has(rowKey);
                            const state = groupFindings[rowKey] ?? {
                              caseRows: [],
                              items: [],
                              total: system.count,
                              page: 1,
                              pageSize: 10,
                              loaded: false,
                              loading: false,
                            };
                            return (
                              <div key={rowKey} className="border-t">
                                <button
                                  type="button"
                                  className="flex w-full min-w-0 flex-wrap items-center gap-2 px-4 py-2.5 pl-10 text-left hover:bg-muted/40"
                                  aria-expanded={systemOpen}
                                  onClick={() => toggleSystem(key, system.system)}
                                >
                                  <ChevronRightIcon
                                    className={cn(
                                      "size-4 shrink-0 text-muted-foreground transition-transform",
                                      systemOpen && "rotate-90",
                                    )}
                                  />
                                  <span className="truncate font-mono text-sm" title={system.label}>
                                    {system.label}
                                  </span>
                                  {system.service && (
                                    <span className="rounded border px-1.5 py-0.5 text-[10px] uppercase text-muted-foreground">
                                      {system.service}
                                    </span>
                                  )}
                                  <span className="ml-auto inline-flex items-center gap-2">
                                    {SEVERITIES.map((level) => {
                                      const count = system[level];
                                      if (count === 0) return null;
                                      return (
                                        <span key={level} className="inline-flex items-center gap-1">
                                          <StatusBadge domain="severity" value={level} dot />
                                          <span className="text-xs tabular-nums text-muted-foreground">{count}</span>
                                        </span>
                                      );
                                    })}
                                    <span className="text-xs tabular-nums text-muted-foreground">
                                      {system.count} 条 · {fmtTime(system.last_found_at)}
                                    </span>
                                  </span>
                                </button>
                                {systemOpen && (
                                  <div className="bg-muted/20">
                                    {state.loading && !state.loaded ? (
                                      <div className="flex min-h-24 items-center justify-center">
                                        <Spinner />
                                      </div>
                                    ) : (
                                      <>
                                        <FindingsTable
                                          items={state.items}
                                          caseRows={state.caseRows}
                                          presentation="task"
                                          selectAllLabel="选择本系统当前页全部"
                                          {...rowProps}
                                        />
                                        <TablePagination
                                          page={state.page}
                                          pageSize={state.pageSize}
                                          total={state.total}
                                          onPageChange={(nextPage) =>
                                            void loadGroup(key, system.system, nextPage, state.pageSize)
                                          }
                                          onPageSizeChange={(nextSize) =>
                                            void loadGroup(key, system.system, 1, nextSize)
                                          }
                                          pageSizeOptions={[10, 20, 50, 100, 200]}
                                        />
                                      </>
                                    )}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                          {systems.total > systems.items.length && (
                            <div className="border-t px-4 py-2 text-xs text-muted-foreground">
                              仅显示前 {systems.items.length} 个系统，请用检索或筛选缩小范围。
                            </div>
                          )}
                        </>
                      )}
                    </CardContent>
                  )}
                </Card>
              );
            })}
            {groups.length === 0 && (
              <Card>
                <CardContent className="py-12 text-center text-sm text-muted-foreground">没有匹配的发现。</CardContent>
              </Card>
            )}
            <TablePagination
              page={page}
              pageSize={pageSize}
              total={groupTotal}
              onPageChange={setPage}
              onPageSizeChange={(nextPageSize) => {
                setPageSize(nextPageSize);
                setPage(1);
              }}
              pageSizeOptions={[5, 10, 20, 50, 100, 200]}
            />
          </div>
        )}
      </div>

      {retestFinding?.finding_id ? (
        <FindingRetestDialog
          key={retestFinding.finding_id}
          findingId={retestFinding.finding_id}
          findingName={retestFinding.name || retestFinding.vulnclass || retestFinding.summary}
          onStarted={(retest) => {
            const findingId = retestFinding.finding_id;
            if (!findingId || retest.conversation_id == null || !["pending", "running"].includes(retest.status)) return;
            retestRefreshVersion.current++;
            const active: ActiveFindingRetest = {
              id: retest.id,
              finding_id: findingId,
              conversation_id: retest.conversation_id,
              status: retest.status === "pending" ? "pending" : "running",
            };
            setActiveRetests((current) => ({ ...current, [findingId]: active }));
          }}
          onClose={() => setRetestFinding(null)}
        />
      ) : null}

      <Dialog
        open={deepenFinding !== null}
        onOpenChange={(open) => {
          if (open || deepening) return;
          setDeepenFinding(null);
          setDeepenDescription("");
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>深入利用漏洞</DialogTitle>
            <DialogDescription className="break-words">
              将在原任务 #{deepenFinding?.task_id} 中创建优先级 10 的 Worker 意图，基于当前漏洞开展二次验证：
              {deepenFinding?.name || deepenFinding?.vulnclass || deepenFinding?.summary}
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="finding-deepen-description">利用描述</FieldLabel>
              <Textarea
                id="finding-deepen-description"
                value={deepenDescription}
                onChange={(event) => setDeepenDescription(event.target.value)}
                maxLength={4000}
                placeholder="描述需要验证的利用路径、边界条件、目标或期望证据"
                disabled={deepening}
              />
              <FieldDescription className="flex justify-between gap-3">
                <span>新意图会继承该漏洞的资产锚点。</span>
                <span className="shrink-0 tabular-nums">{deepenDescription.length} / 4000</span>
              </FieldDescription>
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setDeepenFinding(null);
                setDeepenDescription("");
              }}
              disabled={deepening}
            >
              取消
            </Button>
            <Button onClick={submitDeepen} disabled={deepening || !deepenDescription.trim()}>
              {deepening && <Spinner data-icon="inline-start" />}
              创建深入意图
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>导出发现</DialogTitle>
            <DialogDescription>选择导出范围与格式,生成后浏览器会自动下载。</DialogDescription>
          </DialogHeader>

          <div className="flex flex-col gap-5 py-1">
            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">导出范围</span>
              <RadioGroup value={exportScope} onValueChange={(v) => setExportScope(v as typeof exportScope)}>
                <label htmlFor="export-scope-filtered" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-scope-filtered" value="filtered" /> 导出当前筛选结果（共 {filteredTotal}{" "}
                  条）
                </label>
                <label htmlFor="export-scope-all" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-scope-all" value="all" /> 导出全部
                </label>
                <label
                  htmlFor="export-scope-selected"
                  className={cn("flex items-center gap-2 text-sm", selectedIds.size === 0 && "text-muted-foreground")}
                >
                  <RadioGroupItem id="export-scope-selected" value="selected" disabled={selectedIds.size === 0} />
                  导出勾选的 {selectedIds.size} 条
                </label>
              </RadioGroup>
            </div>

            <div className="flex items-start gap-2 rounded-md border p-3">
              <Checkbox
                id="export-external"
                checked={exportExternal}
                onCheckedChange={(v) => setExportExternal(v === true)}
              />
              <div className="grid gap-1">
                <label htmlFor="export-external" className="text-sm">
                  对外交付版（只含已确认项）
                </label>
                <span className="text-xs text-muted-foreground">
                  未确认、误报、重复、忽略的条目会被自动排除，并在完成后提示排除条数。
                </span>
              </div>
            </div>

            {exportFormat === "client-md" && (
              <Field>
                <FieldLabel htmlFor="export-scope-note">授权与范围声明（写入客户报告）</FieldLabel>
                <InputGroup>
                  <InputGroupInput
                    id="export-scope-note"
                    value={exportScopeNote}
                    onChange={(e) => setExportScopeNote(e.target.value)}
                    placeholder="例如：授权编号 A-2026-11，测试范围 10.0.0.0/8，有效期至 2026-12-31"
                  />
                </InputGroup>
              </Field>
            )}

            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">导出格式</span>
              <div className="flex items-center gap-2">
                <Checkbox
                  id="include-original-reports"
                  checked={includeOriginals}
                  onCheckedChange={(v) => setIncludeOriginals(v === true)}
                />
                <label htmlFor="include-original-reports" className="text-sm">
                  包含原始子报告（默认每个文件夹一份统一报告）
                </label>
              </div>
              <RadioGroup value={exportFormat} onValueChange={(v) => setExportFormat(v as typeof exportFormat)}>
                <label htmlFor="export-format-docx" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-docx" value="docx" /> Word
                  报告（.docx，封面/目录/章节分页，含真实报文）
                </label>
                <label htmlFor="export-format-html" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-html" value="html" /> HTML 分页报告（封面/目录/章节页，可打印 PDF）
                </label>
                <label htmlFor="export-format-client-md" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-client-md" value="client-md" /> 客户交付版 Markdown（中英双语 ·
                  只含已确认项 · 按资产分组修复建议 · 报文附录）
                </label>
                <label htmlFor="export-format-md-single" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-md-single" value="md-single" /> Markdown 汇总报告（单个 .md 文件）
                </label>
                <label htmlFor="export-format-md-zip" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-md-zip" value="md-zip" /> Markdown 分文件（一漏洞一 .md,打包 .zip）
                </label>
                <label htmlFor="export-format-csv" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-csv" value="csv" /> CSV 表格（.csv）
                </label>
                <label htmlFor="export-format-json" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-json" value="json" /> JSON（.json）
                </label>
              </RadioGroup>
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setExportOpen(false)} disabled={exporting}>
              取消
            </Button>
            <Button onClick={doExport} disabled={exporting || (exportScope === "selected" && selectedIds.size === 0)}>
              <DownloadIcon /> {exporting ? "导出中…" : "导出"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
