import {
  Activity,
  ArrowLeftRight,
  Ban,
  BellRing,
  Bomb,
  Bot,
  Brain,
  Bug,
  CircleDot,
  ClipboardList,
  Cloud,
  Container,
  Cpu,
  Crosshair,
  DollarSign,
  FileText,
  Flame,
  FolderOpen,
  FolderSync,
  Gauge,
  Globe,
  HardDrive,
  History,
  Key,
  Layers,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Monitor,
  Network,
  PackageOpen,
  Plug,
  Radio,
  Rocket,
  Route,
  ScrollText,
  Send,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Smartphone,
  Sparkles,
  Swords,
  Target,
  Terminal,
  ThumbsUp,
  TrendingUp,
  Users,
  Webhook,
  Wrench,
  Zap,
} from "lucide-react";

import { t } from "@/i18n";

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
    label: t("Overview"),
    items: [
      { id: "dashboard", title: t("Dashboard"), url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: t("Chat"), url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: t("Engagements"),
    items: [
      { id: "tasks", title: t("Tasks"), url: "/function/tasks", icon: Target },
      { id: "findings", title: t("Findings"), url: "/function/findings", icon: Bug },
      { id: "assets", title: t("Assets"), url: "/function/assets", icon: Network },
      { id: "sync", title: t("Asset Sync"), url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: t("Workspace"), url: "/function/workspace", icon: FolderOpen },
      { id: "reports", title: t("Reports"), url: "/reports", icon: FileText, badge: "new" as NavBadge },
    ],
  },
  {
    id: 3,
    label: t("Evidence"),
    items: [
      { id: "traffic", title: t("Traffic"), url: "/function/traffic", icon: Activity },
      { id: "browser", title: t("Browser"), url: "/function/browser", icon: Globe },
      { id: "browser-pentest", title: t("Browser Pentest"), url: "/tools/browser", icon: Monitor },
      { id: "commands", title: t("Tool Execution"), url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: t("LLM Recording"), url: "/function/llm-records", icon: Radio },
    ],
  },
  {
    id: 4,
    label: t("Red Team Ops"),
    items: [
      { id: "c2-hub", title: t("C2 Hub"), url: "/redteam/c2", icon: Crosshair },
      { id: "c2-sessions", title: t("C2 Sessions"), url: "/redteam/c2/sessions", icon: CircleDot },
      { id: "arsenal", title: t("Arsenal Kit"), url: "/redteam/arsenal", icon: Swords },
      { id: "custom-arsenal", title: t("Custom Arsenal"), url: "/arsenal/custom", icon: PackageOpen, badge: "new" as NavBadge },
      { id: "attack-chains", title: t("Attack Chains"), url: "/redteam/chains", icon: Rocket },
      { id: "payload-factory", title: t("Payload Factory"), url: "/redteam/payload", icon: Bomb, badge: "new" as NavBadge },
      { id: "edr-evasion", title: t("EDR Evasion"), url: "/redteam/evasion", icon: ShieldOff, badge: "new" as NavBadge },
      { id: "ad-attack-path", title: t("AD Attack Path"), url: "/redteam/adpath", icon: Route, badge: "new" as NavBadge },
      { id: "credential-intel", title: t("Credential Intel"), url: "/redteam/credentials", icon: Key, badge: "new" as NavBadge },
      { id: "api-fuzzer", title: t("API Fuzzer"), url: "/redteam/fuzzer", icon: Zap, badge: "new" as NavBadge },
      { id: "traffic-manip", title: t("Traffic Manipulation"), url: "/redteam/traffic", icon: ArrowLeftRight, badge: "new" as NavBadge },
      { id: "pivoting", title: t("Autonomous Pivoting"), url: "/redteam/pivot", icon: Network, badge: "new" as NavBadge },
      { id: "lolbins", title: t("LOLBins Engine"), url: "/redteam/lolbins", icon: Terminal, badge: "new" as NavBadge },
      { id: "container-k8s", title: t("Container & K8s"), url: "/redteam/container", icon: Container, badge: "new" as NavBadge },
      { id: "cloud-privesc", title: t("Cloud Privesc"), url: "/redteam/cloud", icon: Cloud, badge: "new" as NavBadge },
      { id: "oob-burp", title: t("OOB & Burp Suite"), url: "/redteam/oob", icon: Globe, badge: "new" as NavBadge },
    ],
  },
  {
    id: 5,
    label: t("Mobile Pentest"),
    items: [
      { id: "mobsf", title: t("MobSF"), url: "/mobile/mobsf", icon: Smartphone },
      { id: "emulators", title: t("Emulators"), url: "/mobile/emulators", icon: HardDrive },
      { id: "frida", title: t("Frida Hooks"), url: "/mobile/frida", icon: Webhook },
      { id: "binary-analysis", title: t("Binary Analysis"), url: "/mobile/binary", icon: Cpu },
    ],
  },
  {
    id: 11,
    label: t("Security Tools"),
    items: [
      { id: "api-fuzzer", title: t("API Fuzzer"), url: "/tools/fuzzer", icon: Bug, badge: "new" as NavBadge },
      { id: "traffic-manip", title: t("Traffic Manipulation"), url: "/tools/traffic", icon: ArrowLeftRight, badge: "new" as NavBadge },
      { id: "oob-burp", title: t("OOB & Burp Suite"), url: "/tools/oob", icon: Radio, badge: "new" as NavBadge },
    ],
  },
  {
    id: 6,
    label: t("AI & Tools"),
    items: [
      { id: "llm", title: t("LLM"), url: "/system/llm", icon: Brain },
      { id: "agents", title: t("Agent"), url: "/system/agents", icon: Bot },
      { id: "skills", title: t("Skill"), url: "/system/skills", icon: Sparkles },
      { id: "tools", title: t("Tools"), url: "/system/tools", icon: Wrench },
      { id: "mcp", title: t("MCP"), url: "/system/mcp", icon: Plug },
    ],
  },
  {
    id: 7,
    label: t("Planning & Validation"),
    items: [
      { id: "kill-chain", title: t("Kill Chain"), url: "/planner", icon: Route },
      { id: "gates", title: t("Validation Gates"), url: "/gates", icon: ShieldCheck },
      { id: "voting", title: t("Voting"), url: "/voting", icon: ThumbsUp, badge: "new" },
      { id: "engagement-settings", title: t("Engagement Settings"), url: "/settings/engagement", icon: Settings2 },
      { id: "deep-mode", title: t("Deep Mode"), url: "/settings/deep-mode", icon: Flame, badge: "new" },
      { id: "budget", title: t("Budget"), url: "/settings/budget", icon: DollarSign },
    ],
  },
  {
    id: 8,
    label: t("Workers"),
    items: [
      { id: "worker-pool", title: t("Worker Pool"), url: "/workers/pool", icon: Server },
      { id: "worker-models", title: t("Model Config"), url: "/workers/models", icon: Layers },
      { id: "worker-queue", title: t("Job Queue"), url: "/workers/queue", icon: Gauge },
      { id: "worker-intelligence", title: t("Model Intelligence"), url: "/workers/intelligence", icon: TrendingUp, badge: "new" as NavBadge },
      { id: "worker-sessions", title: t("Sessions"), url: "/workers/sessions", icon: History },
      { id: "subscriptions", title: t("Subscriptions"), url: "/workers/subscriptions", icon: Users },
    ],
  },
  {
    id: 9,
    label: t("Guardrails"),
    items: [
      { id: "intercept", title: t("Interception Rules"), url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: t("Asset Interception"), url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: t("Approval Records"), url: "/system/intercept/approvals", icon: ClipboardList },
    ],
  },
  {
    id: 10,
    label: t("Administration"),
    items: [
      { id: "notify", title: t("Notifications"), url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: t("Chat bot"), url: "/system/chat-bridge", icon: Send },
      { id: "logs", title: t("Logs"), url: "/system/logs", icon: ScrollText },
      { id: "settings", title: t("System Settings"), url: "/system/settings", icon: Settings2 },
    ],
  },
];
