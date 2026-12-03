"use client";

import * as React from "react";

import { Loader2Icon, NetworkIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Asset, Company } from "@/lib/types";

// 内网拓扑图：按企业分组，从上到下展示「外→内」网络递进。
// 层级：外部边界 → 暴露面 → 内网 → 核心，每层横向排列节点，纵向连线表示攻击路径。

// ── 网络层级定义（从外到内）─────────────────────────────────────────

type Zone = {
  key: string;
  label: string;
  color: string;
  bgColor: string;
  borderColor: string;
};

const ZONES: Zone[] = [
  { key: "external", label: "外部边界", color: "#3b82f6", bgColor: "#eff6ff", borderColor: "#bfdbfe" },
  { key: "exposed", label: "暴露面", color: "#f59e0b", bgColor: "#fffbeb", borderColor: "#fde68a" },
  { key: "internal", label: "内网", color: "#10b981", bgColor: "#ecfdf5", borderColor: "#a7f3d0" },
  { key: "core", label: "核心", color: "#ef4444", bgColor: "#fef2f2", borderColor: "#fecaca" },
];

const ZONE_INDEX: Record<string, number> = Object.fromEntries(ZONES.map((z, i) => [z.key, i]));

// ── 节点分类 ──────────────────────────────────────────────────────────

type TopoNode = {
  id: string;
  label: string;
  zone: string; // external | exposed | internal | core
  assetId?: number;
  type: string;
  ip?: string;
  port?: number;
  url?: string;
  detail?: string;
};

type TopoEdge = { from: string; to: string };

// isPrivateIP 判断是否内网地址
function isPrivateIP(ip: string): boolean {
  if (!ip) return false;
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  const [a, b] = parts.map(Number);
  if (isNaN(a) || isNaN(b)) return false;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

// isDatabasePort 判断是否数据库/核心服务端口
function isDatabasePort(port: number): boolean {
  return [1433, 1521, 3306, 5432, 27017, 6379, 11211, 5984, 9200].includes(port);
}

// classifyZone 把资产归入网络层级
function classifyZone(asset: Asset): string {
  const ip = asset.ip ?? "";
  const type = asset.type;
  const port = asset.port ?? 0;

  // 域名类 → 外部边界
  if (type === "root_domain" || type === "subdomain") return "external";

  // IP 类
  if (type === "ip") {
    return isPrivateIP(ip) ? "internal" : "external";
  }

  // 服务/应用/端点
  if (type === "service" || type === "app" || type === "endpoint") {
    // 数据库端口 → 核心
    if (port > 0 && isDatabasePort(port)) return "core";
    // 私网 IP 上的服务 → 内网
    if (ip && isPrivateIP(ip)) return "internal";
    // 公网 IP 上的服务 → 暴露面
    if (ip) return "exposed";
    // 没有 IP 的服务（域名上的）→ 暴露面
    return "exposed";
  }

  // 凭据类 → 核心（凭据以 intelligence 存储，不作为 asset 节点出现）

  // 默认 → 内网
  return "internal";
}

// buildTopology 按企业构建网络递进拓扑
function buildTopology(assets: Asset[], companyName?: string): { nodes: TopoNode[]; edges: TopoEdge[] } {
  const nodes: TopoNode[] = [];
  const edges: TopoEdge[] = [];
  const keyMap = new Map<string, string>(); // "ip:port" or "domain" → node id

  // 1. 外部边界：根域名、子域名、公网 IP
  for (const a of assets) {
    if (classifyZone(a) !== "external") continue;
    const type = a.type;
    let label = "";
    let id = "";

    if (type === "root_domain") {
      label = a.domain ?? "";
      id = `ext:${label}`;
    } else if (type === "subdomain") {
      label = a.domain ?? "";
      id = `ext:${label}`;
    } else if (type === "ip") {
      label = a.ip ?? "";
      id = `ext:${label}`;
    } else {
      continue;
    }

    if (!keyMap.has(id)) {
      keyMap.set(id, id);
      nodes.push({
        id, label, zone: "external", assetId: a.id, type,
        ip: a.ip, port: a.port, url: a.url,
      });
    }
  }

  // 2. 暴露面：公网 IP 上的服务
  for (const a of assets) {
    if (classifyZone(a) !== "exposed") continue;
    const ip = a.ip ?? "";
    const port = a.port ?? 0;
    const label = ip ? `${ip}:${port || "?"}` : (a.domain ?? a.url ?? "service");
    const id = `exp:${ip}:${port}`;
    if (!keyMap.has(id)) {
      keyMap.set(id, id);
      nodes.push({
        id, label, zone: "exposed", assetId: a.id, type: a.type,
        ip, port, url: a.url,
        detail: a.service_name || a.app_name || "",
      });
      // 连线：暴露面服务 → 其所属 IP（外部边界）
      if (ip && keyMap.has(`ext:${ip}`)) {
        edges.push({ from: `ext:${ip}`, to: id });
      }
      // 或连线到域名
      if (a.domain && keyMap.has(`ext:${a.domain}`)) {
        edges.push({ from: `ext:${a.domain}`, to: id });
      }
    }
  }

  // 3. 内网：私网 IP、私网上的服务
  for (const a of assets) {
    if (classifyZone(a) !== "internal") continue;
    const type = a.type;
    let label = "";
    let id = "";

    if (type === "ip") {
      label = a.ip ?? "";
      id = `int:${label}`;
    } else if (type === "service" || type === "app") {
      const ip = a.ip ?? "";
      const port = a.port ?? 0;
      label = ip ? `${ip}:${port || "?"}` : (a.domain ?? "internal-svc");
      id = `int:${ip}:${port}`;
    } else {
      continue;
    }

    if (!keyMap.has(id)) {
      keyMap.set(id, id);
      nodes.push({
        id, label, zone: "internal", assetId: a.id, type,
        ip: a.ip, port: a.port, url: a.url,
      });
      // 连线：内网节点 → 暴露面或外部边界（表示从哪横向过来）
      const ip = a.ip ?? "";
      if (ip) {
        // 找暴露面上同一 IP 的服务
        const exposedKey = `exp:${ip}:0`;
        // 更强的连线：如果有暴露面服务连到同一个公网 IP
        for (const n of nodes) {
          if (n.zone === "exposed" && n.ip === ip) {
            edges.push({ from: n.id, to: id });
            break;
          }
        }
      }
      // 域名 → 内网服务
      if (a.domain && keyMap.has(`ext:${a.domain}`)) {
        edges.push({ from: `ext:${a.domain}`, to: id });
      }
    }
  }

  // 4. 核心：数据库、内部应用、凭据
  for (const a of assets) {
    if (classifyZone(a) !== "core") continue;
    const type = a.type;
    let label = "";
    let id = "";

    if (type === "service" || type === "app") {
      const ip = a.ip ?? "";
      const port = a.port ?? 0;
      label = ip ? `${ip}:${port || "?"}` : (a.app_name ?? a.service_name ?? "core");
      id = `core:${ip}:${port}`;
    } else if (type === "endpoint") {
      label = a.domain ?? a.ip ?? "endpoint";
      id = `core:${label}${a.id}`;
    } else {
      continue;
    }

    if (!keyMap.has(id)) {
      keyMap.set(id, id);
      nodes.push({
        id, label, zone: "core", assetId: a.id, type,
        ip: a.ip, port: a.port, url: a.url,
        detail: a.app_name || a.service_name || "",
      });
      // 连线：核心 → 内网（数据从内网可达核心）
      const ip = a.ip ?? "";
      if (ip) {
        for (const n of nodes) {
          if (n.zone === "internal" && n.ip === ip) {
            edges.push({ from: n.id, to: id });
            break;
          }
        }
      }
    }
  }

  return { nodes, edges };
}

// ── 布局计算 ──────────────────────────────────────────────────────────

type LayoutNode = TopoNode & { x: number; y: number; width: number };

function computeLayout(nodes: TopoNode[]): LayoutNode[] {
  const result: LayoutNode[] = [];
  const zoneNodes: Record<string, TopoNode[]> = {};
  for (const z of ZONES) zoneNodes[z.key] = [];
  for (const n of nodes) {
    (zoneNodes[n.zone] ??= []).push(n);
  }

  const layerHeight = 140;
  const nodeWidth = 160;
  const nodeHeight = 48;
  const padding = 40;
  const startX = padding;

  for (const zone of ZONES) {
    const layerNodes = zoneNodes[zone.key] ?? [];
    const layerIdx = ZONE_INDEX[zone.key] ?? 0;
    const layerY = padding + layerIdx * layerHeight;
    const totalWidth = Math.max(nodeWidth * layerNodes.length + padding * 2, 800);
    layerNodes.forEach((n, i) => {
      const x = startX + (i * (nodeWidth + 16));
      result.push({ ...n, x, y: layerY, width: nodeWidth });
    });
  }

  return result;
}

// ── 页面 ──────────────────────────────────────────────────────────────

export default function TopologyPage() {
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [selectedCompany, setSelectedCompany] = React.useState<number | "">("");
  const [assets, setAssets] = React.useState<Asset[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [collapsedZones, setCollapsedZones] = React.useState<Set<string>>(new Set());

  // 加载企业列表
  React.useEffect(() => {
    api.companies().then(setCompanies).catch(() => {});
  }, []);

  // 加载资产（选中企业时按 company_id 过滤）
  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const page = await api.assets("", 2000);
      const all = page.assets ?? [];
      if (selectedCompany !== "") {
        setAssets(all.filter((a) => a.company_id === selectedCompany));
      } else {
        setAssets(all);
      }
    } catch (e) {
      toast.error("加载资产失败：" + (e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [selectedCompany]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const selectedCompanyName = companies.find((c) => c.id === selectedCompany)?.name;
  const { nodes, edges } = React.useMemo(
    () => buildTopology(assets, selectedCompanyName),
    [assets, selectedCompanyName],
  );
  const layoutNodes = React.useMemo(() => computeLayout(nodes), [nodes]);

  const toggleZone = (key: string) => {
    setCollapsedZones((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const svgW = Math.max(900, ...layoutNodes.map((n) => n.x + n.width + 40));
  const svgH = ZONES.length * 140 + 40;

  return (
    <div className="flex flex-1 flex-col gap-4 p-4 lg:p-6">
      {/* 标题 + 企业选择 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold">
            <NetworkIcon className="size-5" /> 内网拓扑图
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            按企业分组，从上到下展示「外部边界 → 暴露面 → 内网 → 核心」的网络递进。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            className="h-8 rounded-md border border-input bg-background px-2 text-xs"
            value={selectedCompany}
            onChange={(e) => setSelectedCompany(e.target.value ? Number(e.target.value) : "")}
          >
            <option value="">全部企业</option>
            {companies.map((c) => (
              <option key={c.id} value={c.id}>{c.name}</option>
            ))}
          </select>
          <Button size="sm" variant="outline" disabled={loading} onClick={() => void load()}>
            {loading ? <Loader2Icon className="size-4 animate-spin" /> : <RefreshCwIcon className="size-4" />}
          </Button>
        </div>
      </div>

      {/* 统计概览 */}
      <div className="flex flex-wrap gap-2">
        {ZONES.map((z) => {
          const count = nodes.filter((n) => n.zone === z.key).length;
          return (
            <Badge key={z.key} variant="outline" className="gap-1.5 border-0" style={{ backgroundColor: z.bgColor, color: z.color }}>
              <span className="size-2 rounded-full" style={{ backgroundColor: z.color }} />
              {z.label} {count}
            </Badge>
          );
        })}
        {selectedCompanyName && (
          <Badge variant="secondary">{selectedCompanyName}</Badge>
        )}
      </div>

      {/* 拓扑图 */}
      <Card className="flex-1 overflow-hidden">
        <CardHeader className="flex-row items-center justify-between">
          <CardTitle className="text-sm">
            {nodes.length} 个节点 · {edges.length} 条攻击路径
          </CardTitle>
        </CardHeader>
        <CardContent className="overflow-auto p-0">
          {nodes.length === 0 ? (
            <div className="py-16 text-center">
              <NetworkIcon className="mx-auto size-8 text-muted-foreground/40" />
              <p className="mt-2 text-sm text-muted-foreground">
                暂无资产。选择企业后，任务发现资产会自动出现在对应层级。
              </p>
            </div>
          ) : (
            <svg width={svgW} height={svgH} viewBox={`0 0 ${svgW} ${svgH}`} className="block">
              {/* 层级背景带 */}
              {ZONES.map((zone, layerIdx) => {
                const y = 20 + layerIdx * 140;
                const isCollapsed = collapsedZones.has(zone.key);
                const zoneNodes = nodes.filter((n) => n.zone === zone.key);
                return (
                  <g key={zone.key}>
                    <rect
                      x={0} y={y - 10} width={svgW} height={130}
                      fill={zone.bgColor}
                      opacity={0.5}
                      rx={8}
                    />
                    <text
                      x={16} y={y + 4}
                      fontSize={11}
                      fontWeight={600}
                      fill={zone.color}
                    >
                      {zone.label}
                      <tspan fontSize={9} fill={zone.color} opacity={0.7}>
                        {" "}({zoneNodes.length})
                      </tspan>
                    </text>
                    <text
                      x={svgW - 16} y={y + 4}
                      fontSize={9}
                      fill={zone.color}
                      opacity={0.5}
                      textAnchor="end"
                      className="cursor-pointer select-none"
                      onClick={() => toggleZone(zone.key)}
                    >
                      {isCollapsed ? "展开 ▸" : "折叠 ▾"}
                    </text>
                    {isCollapsed && (
                      <rect x={0} y={y - 10} width={svgW} height={130} fill="white" opacity={0.85} rx={8} />
                    )}
                  </g>
                );
              })}

              {/* 连线 */}
              {edges.map((e, i) => {
                const from = layoutNodes.find((n) => n.id === e.from);
                const to = layoutNodes.find((n) => n.id === e.to);
                if (!from || !to) return null;
                const x1 = from.x + from.width / 2;
                const y1 = from.y + 48;
                const x2 = to.x + to.width / 2;
                const y2 = to.y;
                const midY = (y1 + y2) / 2;
                return (
                  <path
                    key={`e-${i}`}
                    d={`M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`}
                    stroke="#94a3b8"
                    strokeWidth={1.5}
                    fill="none"
                    opacity={0.4}
                    strokeDasharray="5 3"
                  />
                );
              })}

              {/* 节点 */}
              {layoutNodes
                .filter((n) => !collapsedZones.has(n.zone))
                .map((n) => {
                  const zone = ZONES.find((z) => z.key === n.zone)!;
                  const typeLabel: Record<string, string> = {
                    root_domain: "根域", subdomain: "子域", ip: "IP",
                    service: "服务", app: "应用", endpoint: "端点",
                  };
                  return (
                    <g key={n.id} transform={`translate(${n.x}, ${n.y})`} className="cursor-pointer">
                      {/* 节点卡片 */}
                      <rect
                        x={0} y={0} width={n.width} height={48}
                        rx={6}
                        fill="white"
                        stroke={zone.color}
                        strokeWidth={1.5}
                        opacity={0.95}
                      />
                      {/* 左侧色条 */}
                      <rect x={0} y={0} width={4} height={48} rx={2} fill={zone.color} />
                      {/* 标签 */}
                      <text x={12} y={18} fontSize={11} fontWeight={500} fill="#1e293b" className="select-none">
                        {n.label.length > 20 ? n.label.slice(0, 20) + "…" : n.label}
                      </text>
                      {/* 类型 + 端口 */}
                      <text x={12} y={34} fontSize={9} fill={zone.color} className="select-none">
                        {typeLabel[n.type] ?? n.type}
                        {n.port ? `:${n.port}` : ""}
                        {n.detail ? ` · ${n.detail}` : ""}
                      </text>
                    </g>
                  );
                })}
            </svg>
          )}
        </CardContent>
      </Card>

      {/* 图例 */}
      <div className="flex flex-wrap items-center gap-4">
        {ZONES.map((z) => (
          <div key={z.key} className="flex items-center gap-1.5">
            <div className="size-3 rounded-full" style={{ backgroundColor: z.color }} />
            <span className="text-xs text-muted-foreground">{z.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
