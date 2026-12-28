"use client";

import * as React from "react";

import {
  ArrowRightIcon,
  GridIcon,
  NetworkIcon,
  PlayIcon,
  PlusIcon,
  SearchIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";

const ATTACK_CHAINS = [
  { name: "AD Coerce → Relay → ADCS", category: "Active Directory", steps: 4, severity: "critical" },
  { name: "Kerberoast → Crack → Domain Admin", category: "Active Directory", steps: 3, severity: "critical" },
  { name: "SSRF → AWS IMDS → Account Compromise", category: "Cloud", steps: 4, severity: "high" },
  { name: "SQLi → RCE → LPE → Pivot", category: "Web + Infra", steps: 5, severity: "critical" },
  { name: "SSTI → RCE → Cloud Takeover", category: "Web + Cloud", steps: 4, severity: "critical" },
  { name: "XSS → Session Hijack → Account Takeover", category: "Web", steps: 3, severity: "high" },
  { name: "Upload → LFI → RCE → LPE", category: "Web + Infra", steps: 5, severity: "critical" },
  { name: "Subdomain Takeover → Phishing", category: "Recon", steps: 3, severity: "medium" },
  { name: "Deserialization → RCE", category: "Web", steps: 2, severity: "critical" },
  { name: "Default Creds → Domain Admin", category: "Active Directory", steps: 3, severity: "high" },
  { name: "Git Exposed → Secrets → RCE", category: "Web", steps: 3, severity: "critical" },
  { name: "RBCD + S4U → ADCS ESC", category: "Active Directory", steps: 5, severity: "critical" },
];

const severityColor: Record<string, string> = {
  critical: "bg-red-500/10 text-red-600 dark:text-red-400",
  high: "bg-orange-500/10 text-orange-600 dark:text-orange-400",
  medium: "bg-yellow-500/10 text-yellow-600 dark:text-yellow-400",
  low: "bg-blue-500/10 text-blue-600 dark:text-blue-400",
};

const severityNodeColor: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
};

function GraphView({ chains }: { chains: typeof ATTACK_CHAINS }) {
  const [hovered, setHovered] = React.useState<string | null>(null);

  const rows = 4;
  const cols = Math.ceil(chains.length / rows);
  const nodeW = 180;
  const nodeH = 110;
  const padX = 40;
  const padY = 30;
  const svgW = cols * (nodeW + padX) + padX;
  const svgH = rows * (nodeH + padY) + padY;

  return (
    <div className="overflow-auto rounded-lg border bg-background p-4">
      <svg width={svgW} height={svgH} className="min-w-full">
        {chains.map((chain, idx) => {
          const col = Math.floor(idx / rows);
          const row = idx % rows;
          const x = padX + col * (nodeW + padX);
          const y = padY + row * (nodeH + padY);
          const color = severityNodeColor[chain.severity];
          const isHovered = hovered === chain.name;
          const steps = chain.name.split(" → ");

          return (
            <g
              key={chain.name}
              onMouseEnter={() => setHovered(chain.name)}
              onMouseLeave={() => setHovered(null)}
              className="cursor-pointer"
            >
              <rect
                x={x}
                y={y}
                width={nodeW}
                height={nodeH}
                rx={8}
                fill={isHovered ? `${color}22` : "transparent"}
                stroke={color}
                strokeWidth={isHovered ? 2.5 : 1.5}
                opacity={isHovered ? 1 : 0.7}
              />
              <text
                x={x + nodeW / 2}
                y={y + 18}
                textAnchor="middle"
                className="fill-foreground text-[11px] font-semibold"
              >
                {chain.category}
              </text>

              {/* Step nodes */}
              {steps.map((step, si) => {
                const stepX = x + 14 + si * ((nodeW - 28) / Math.max(steps.length - 1, 1));
                const stepY = y + 50;
                const r = 12;
                return (
                  <React.Fragment key={si}>
                    <circle cx={stepX} cy={stepY} r={r} fill={color} opacity={0.8} />
                    <text
                      x={stepX}
                      y={stepY + 4}
                      textAnchor="middle"
                      className="fill-white text-[9px] font-bold"
                    >
                      {si + 1}
                    </text>
                    {si < steps.length - 1 && (
                      <line
                        x1={stepX + r + 2}
                        y1={stepY}
                        x2={x + 14 + (si + 1) * ((nodeW - 28) / Math.max(steps.length - 1, 1)) - r - 2}
                        y2={stepY}
                        stroke={color}
                        strokeWidth={1.5}
                        opacity={0.5}
                      />
                    )}
                    {isHovered && (
                      <text
                        x={stepX}
                        y={stepY + r + 14}
                        textAnchor="middle"
                        className="fill-muted-foreground text-[8px]"
                      >
                        {step.trim()}
                      </text>
                    )}
                  </React.Fragment>
                );
              })}

              <text
                x={x + nodeW / 2}
                y={y + nodeH - 8}
                textAnchor="middle"
                className="fill-muted-foreground text-[9px]"
              >
                {chain.severity.toUpperCase()} · {chain.steps} steps
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export default function AttackChainsPage() {
  const [search, setSearch] = React.useState("");
  const [view, setView] = React.useState<"cards" | "graph">("cards");
  const [createOpen, setCreateOpen] = React.useState(false);
  const [newChain, setNewChain] = React.useState({ name: "", category: "Web", severity: "high", steps: "", description: "" });

  const filtered = ATTACK_CHAINS.filter(
    (c) =>
      !search ||
      c.name.toLowerCase().includes(search.toLowerCase()) ||
      c.category.toLowerCase().includes(search.toLowerCase()),
  );

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Attack Chains")}</h1>
          <p className="text-muted-foreground">
            {t("Pre-built multi-step attack chains for autonomous exploitation")}
          </p>
        </div>
        <Dialog open={createOpen} onOpenChange={setCreateOpen}>
          <DialogTrigger asChild>
            <Button><PlusIcon className="mr-2 h-4 w-4" />{t("New Chain")}</Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{t("New Attack Chain")}</DialogTitle></DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="grid gap-2">
                <Label>{t("Chain Name")}</Label>
                <Input placeholder="SQLi → RCE → LPE" value={newChain.name} onChange={(e) => setNewChain({ ...newChain, name: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t("Description")}</Label>
                <Textarea placeholder={t("Describe the attack chain steps...")} value={newChain.description} onChange={(e) => setNewChain({ ...newChain, description: e.target.value })} />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="grid gap-2">
                  <Label>{t("Category")}</Label>
                  <Select value={newChain.category} onValueChange={(v) => setNewChain({ ...newChain, category: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {["Web", "Active Directory", "Cloud", "Web + Infra", "Web + Cloud", "Recon", "Mobile", "IoT"].map((c) => (
                        <SelectItem key={c} value={c}>{c}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid gap-2">
                  <Label>{t("Severity")}</Label>
                  <Select value={newChain.severity} onValueChange={(v) => setNewChain({ ...newChain, severity: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {["critical", "high", "medium", "low"].map((s) => (
                        <SelectItem key={s} value={s}>{s}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="grid gap-2">
                <Label>{t("Steps (comma-separated)")}</Label>
                <Input placeholder="SQLi, RCE, LPE, Pivot" value={newChain.steps} onChange={(e) => setNewChain({ ...newChain, steps: e.target.value })} />
              </div>
              <Button onClick={() => { console.log("New chain:", newChain); setCreateOpen(false); setNewChain({ name: "", category: "Web", severity: "high", steps: "", description: "" }); }}>
                {t("Create Chain")}
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>

      <div className="flex items-center gap-2">
        <div className="relative flex-1">
          <SearchIcon className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder={t("Search chains...")}
            className="pl-10"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <div className="flex rounded-md border">
          <Button
            variant={view === "cards" ? "secondary" : "ghost"}
            size="sm"
            onClick={() => setView("cards")}
          >
            <GridIcon className="mr-1 h-4 w-4" /> {t("Cards")}
          </Button>
          <Button
            variant={view === "graph" ? "secondary" : "ghost"}
            size="sm"
            onClick={() => setView("graph")}
          >
            <NetworkIcon className="mr-1 h-4 w-4" /> {t("Graph")}
          </Button>
        </div>
      </div>

      {view === "graph" ? (
        <GraphView chains={filtered} />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {filtered.map((chain) => (
            <Card key={chain.name} className="transition-colors hover:bg-accent/50">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-sm">{chain.name}</CardTitle>
                  <Badge className={severityColor[chain.severity]}>{chain.severity}</Badge>
                </div>
                <CardDescription>{chain.category}</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1 text-muted-foreground text-xs">
                    {Array.from({ length: chain.steps }).map((_, i) => (
                      <React.Fragment key={i}>
                        <span className="rounded bg-primary/10 px-1.5 py-0.5">{i + 1}</span>
                        {i < chain.steps - 1 && <ArrowRightIcon className="h-3 w-3" />}
                      </React.Fragment>
                    ))}
                  </div>
                  <Button variant="ghost" size="sm">
                    <PlayIcon className="mr-1 h-3 w-3" /> {t("Run")}
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
