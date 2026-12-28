"use client";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { RadioIcon, GlobeIcon, PlusIcon, ActivityIcon, ServerIcon } from "lucide-react";

interface OOBProbe { id: string; label: string; type: string; callbackURL: string; interactions: number; lastHit: string; status: string; }
const mockProbes: OOBProbe[] = [
  { id: "1", label: "ssrf-check-login", type: "http", callbackURL: "https://oob.example.com/c/abc123", interactions: 3, lastHit: "2m ago", status: "active" },
  { id: "2", label: "blind-sqli-users", type: "dns", callbackURL: "abc456.dns.oob.example.com", interactions: 1, lastHit: "15m ago", status: "active" },
  { id: "3", label: "xxe-external", type: "http", callbackURL: "https://oob.example.com/c/def789", interactions: 0, lastHit: "-", status: "waiting" },
  { id: "4", label: "ldap-log4j", type: "ldap", callbackURL: "ldap://oob.example.com:1389/exploit", interactions: 7, lastHit: "30s ago", status: "active" },
  { id: "5", label: "smtp-header-inject", type: "smtp", callbackURL: "smtp://oob.example.com:2525", interactions: 0, lastHit: "-", status: "waiting" },
];
const typeColors: Record<string,string> = { http: "bg-green-500/10 text-green-400", dns: "bg-blue-500/10 text-blue-400", ldap: "bg-purple-500/10 text-purple-400", smtp: "bg-orange-500/10 text-orange-400" };
const statusColors: Record<string,string> = { active: "bg-green-500/10 text-green-400", waiting: "bg-yellow-500/10 text-yellow-400" };

export default function OOBPage() {
  const [search, setSearch] = React.useState("");
  const filtered = mockProbes.filter((p) => !search || p.label.toLowerCase().includes(search.toLowerCase()));
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div><h1 className="text-2xl font-bold">{t("Out-of-Band Testing")}</h1><p className="text-sm text-muted-foreground">{t("OOB callback server for blind injection detection + Burp Suite MCP integration")}</p></div>
        <div className="flex gap-2"><Button variant="outline"><ServerIcon className="mr-2 h-4 w-4" />{t("Burp Suite MCP")}</Button><Button><PlusIcon className="mr-2 h-4 w-4" />{t("New Probe")}</Button></div>
      </div>
      <div className="grid grid-cols-4 gap-4">
        <Card><CardContent className="pt-6"><div className="flex items-center gap-3"><RadioIcon className="h-8 w-8 text-primary" /><div><p className="text-2xl font-bold">{mockProbes.length}</p><p className="text-xs text-muted-foreground">{t("Active Probes")}</p></div></div></CardContent></Card>
        <Card><CardContent className="pt-6"><div className="flex items-center gap-3"><ActivityIcon className="h-8 w-8 text-green-400" /><div><p className="text-2xl font-bold">{mockProbes.reduce((s,p)=>s+p.interactions,0)}</p><p className="text-xs text-muted-foreground">{t("Total Callbacks")}</p></div></div></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">4</p><p className="text-xs text-muted-foreground">{t("Protocol Types")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockProbes.filter(p=>p.status==="active").length}</p><p className="text-xs text-muted-foreground">{t("Receiving Hits")}</p></CardContent></Card>
      </div>
      <Input placeholder={t("Search probes...")} value={search} onChange={(e) => setSearch(e.target.value)} className="max-w-sm" />
      <div className="grid gap-3">{filtered.map((probe)=>(
        <Card key={probe.id}><CardContent className="py-3"><div className="flex items-center justify-between"><div className="flex items-center gap-4"><RadioIcon className="h-5 w-5 text-muted-foreground" /><div><p className="font-medium">{probe.label}</p><p className="text-xs text-muted-foreground font-mono">{probe.callbackURL}</p><div className="flex items-center gap-2 mt-1"><Badge className={typeColors[probe.type]||""}>{probe.type.toUpperCase()}</Badge><Badge className={statusColors[probe.status]||""}>{probe.status}</Badge></div></div></div><div className="flex items-center gap-4"><div className="text-right"><p className="text-xs text-muted-foreground">{t("Callbacks")}</p><p className="text-lg font-bold">{probe.interactions}</p></div><div className="text-right"><p className="text-xs text-muted-foreground">{t("Last Hit")}</p><p className="text-sm">{probe.lastHit}</p></div><Button size="sm" variant="outline">{t("View")}</Button></div></div></CardContent></Card>
      ))}</div>
    </div>
  );
}
