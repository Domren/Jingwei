import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  Crosshair,
  FileText,
  FlaskConical,
  FolderOpen,
  Globe2,
  KeyRound,
  LayoutDashboard,
  LockKeyhole,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radar,
  Repeat,
  ScanSearch,
  Search,
  ScrollText,
  ServerCog,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Waypoints,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "功能",
    items: [
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "对话", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "任务", url: "/function/tasks", icon: Target },
      { id: "findings", title: "发现", url: "/function/findings", icon: Bug },
      { id: "vuln-report", title: "漏洞报告", url: "/function/vuln-report", icon: FileText },
      {
        id: "deep",
        title: "深度利用",
        icon: Crosshair,
        subItems: [
          { id: "deep-pocs", title: "POC 库", url: "/function/pocs", icon: FlaskConical },
          { id: "deep-github-poc", title: "GitHub PoC 检索", url: "/function/github-poc", icon: Search },
          { id: "deep-cve-poc", title: "CVE PoC 采集", url: "/function/cve-poc", icon: Radar },
          { id: "deep-scans", title: "自动化漏扫", url: "/function/scans", icon: Radar },
          { id: "deep-icp", title: "ICP 查询", url: "/function/icp", icon: ScanSearch },
          { id: "deep-subdomains", title: "子域名枚举", url: "/function/subdomains", icon: Globe2 },
          { id: "deep-credscan", title: "弱口令检测", url: "/function/deep/credscan", icon: LockKeyhole },
          { id: "deep-webshells", title: "Webshell 管理", url: "/function/deep/webshells", icon: ServerCog },
          { id: "deep-intranet", title: "内网渗透", url: "/function/deep/intranet", icon: Waypoints },
          { id: "deep-credentials", title: "凭据库", url: "/function/deep/credentials", icon: KeyRound },
          { id: "deep-topology", title: "内网拓扑", url: "/function/deep/topology", icon: Network },
          { id: "deep-resources", title: "受管资源", url: "/function/deep/resources", icon: ShieldCheck },
        ],
      },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
      { id: "repeater", title: "请求重发", url: "/function/repeater", icon: Repeat },
      { id: "commands", title: "工具执行", url: "/function/commands", icon: Terminal },
      { id: "assets", title: "资产", url: "/function/assets", icon: Network },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 2,
    label: "系统",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
