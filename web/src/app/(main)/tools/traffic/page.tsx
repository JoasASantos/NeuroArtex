"use client";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { ActivityIcon, PlayIcon, PauseIcon, EditIcon, EyeIcon } from "lucide-react";

interface InterceptRule { id: string; name: string; pattern: string; action: string; target: string; matches: number; active: boolean; }
const mockRules: InterceptRule[] = [
  { id: "1", name: "JWT Token Replay", pattern: "Authorization: Bearer *", action: "modify", target: "Replace with captured admin token", matches: 24, active: true },
  { id: "2", name: "CSRF Bypass", pattern: "X-CSRF-Token: *", action: "remove", target: "Strip CSRF header", matches: 12, active: true },
  { id: "3", name: "Session Fixation", pattern: "Set-Cookie: session=*", action: "modify", target: "Replace session ID", matches: 8, active: false },
  { id: "4", name: "API Version Downgrade", pattern: "/api/v2/*", action: "modify", target: "Rewrite to /api/v1/*", matches: 15, active: true },
  { id: "5", name: "Client-Side Validation Bypass", pattern: "Content-Type: application/json", action: "modify", target: "Inject invalid types", matches: 30, active: true },
];
const actionColors: Record<string,string> = { modify: "bg-purple-500/10 text-purple-400", remove: "bg-red-500/10 text-red-400", inject: "bg-orange-500/10 text-orange-400", log: "bg-blue-500/10 text-blue-400" };

export default function TrafficModPage() {
  const [search, setSearch] = React.useState("");
  const filtered = mockRules.filter((r) => !search || r.name.toLowerCase().includes(search.toLowerCase()));
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div><h1 className="text-2xl font-bold">{t("Traffic Manipulation")}</h1><p className="text-sm text-muted-foreground">{t("Real-time request/response interception, modification, and replay during engagements")}</p></div>
        <Button><EditIcon className="mr-2 h-4 w-4" />{t("New Rule")}</Button>
      </div>
      <div className="grid grid-cols-4 gap-4">
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockRules.length}</p><p className="text-xs text-muted-foreground">{t("Intercept Rules")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockRules.filter(r=>r.active).length}</p><p className="text-xs text-muted-foreground">{t("Active")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockRules.reduce((s,r)=>s+r.matches,0)}</p><p className="text-xs text-muted-foreground">{t("Total Matches")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">4</p><p className="text-xs text-muted-foreground">{t("Action Types")}</p></CardContent></Card>
      </div>
      <Input placeholder={t("Search rules...")} value={search} onChange={(e) => setSearch(e.target.value)} className="max-w-sm" />
      <div className="grid gap-3">{filtered.map((rule)=>(
        <Card key={rule.id}><CardContent className="py-3"><div className="flex items-center justify-between"><div className="flex items-center gap-4"><ActivityIcon className={`h-5 w-5 ${rule.active?"text-green-400":"text-muted-foreground"}`} /><div><p className="font-medium">{rule.name}</p><p className="text-xs text-muted-foreground font-mono">{rule.pattern}</p><div className="flex items-center gap-2 mt-1"><Badge className={actionColors[rule.action]||""}>{rule.action}</Badge><Badge variant="outline">{rule.matches} matches</Badge></div></div></div><div className="flex items-center gap-4"><div className="text-right max-w-xs"><p className="text-xs text-muted-foreground">{t("Target")}</p><p className="text-sm">{rule.target}</p></div><Button size="sm" variant="outline">{rule.active?<PauseIcon className="h-4 w-4" />:<PlayIcon className="h-4 w-4" />}</Button><Button size="sm" variant="outline"><EyeIcon className="h-4 w-4" /></Button></div></div></CardContent></Card>
      ))}</div>
    </div>
  );
}
