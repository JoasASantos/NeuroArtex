"use client";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { GitBranchIcon, PlayIcon, DatabaseIcon, NetworkIcon, ShieldAlertIcon } from "lucide-react";

interface AttackPath { id: string; name: string; source: string; target: string; hops: number; techniques: string[]; risk: string; adcsEsc: string; }
const mockPaths: AttackPath[] = [
  { id: "1", name: "User → Domain Admin via Kerberoast", source: "john.doe@CORP", target: "DA-GROUP", hops: 3, techniques: ["Kerberoast","Pass-the-Hash","DCSync"], risk: "critical", adcsEsc: "" },
  { id: "2", name: "ADCS ESC1 → Enterprise Admin", source: "svc_web@CORP", target: "EA-GROUP", hops: 2, techniques: ["ESC1 Template Abuse","Certificate Auth"], risk: "critical", adcsEsc: "ESC1" },
  { id: "3", name: "GenericWrite → Targeted Kerberoast", source: "helpdesk@CORP", target: "SQL-ADMINS", hops: 2, techniques: ["GenericWrite","Targeted Kerberoast"], risk: "high", adcsEsc: "" },
  { id: "4", name: "ADCS ESC8 → NTLM Relay to CA", source: "ANY", target: "CA-SERVER", hops: 1, techniques: ["PetitPotam","NTLM Relay","ESC8"], risk: "critical", adcsEsc: "ESC8" },
  { id: "5", name: "Delegation Abuse → Unconstrained", source: "web-srv$@CORP", target: "DC01", hops: 2, techniques: ["Unconstrained Delegation","TGT Extraction","DCSync"], risk: "critical", adcsEsc: "" },
];
const riskColors: Record<string,string> = { medium: "bg-yellow-500/10 text-yellow-400", high: "bg-orange-500/10 text-orange-400", critical: "bg-red-500/10 text-red-400" };

export default function ADPathPage() {
  const [search, setSearch] = React.useState("");
  const filtered = mockPaths.filter((p) => !search || p.name.toLowerCase().includes(search.toLowerCase()));
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div><h1 className="text-2xl font-bold">{t("AD Attack Path Engine")}</h1><p className="text-sm text-muted-foreground">{t("BloodHound-integrated attack path analysis with ADCS ESC1-ESC13 detection")}</p></div>
        <div className="flex gap-2"><Button variant="outline"><DatabaseIcon className="mr-2 h-4 w-4" />{t("Import BloodHound")}</Button><Button><NetworkIcon className="mr-2 h-4 w-4" />{t("Scan Domain")}</Button></div>
      </div>
      <div className="grid grid-cols-4 gap-4">
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockPaths.length}</p><p className="text-xs text-muted-foreground">{t("Attack Paths")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockPaths.filter(p=>p.risk==="critical").length}</p><p className="text-xs text-muted-foreground">{t("Critical Paths")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockPaths.filter(p=>p.adcsEsc).length}</p><p className="text-xs text-muted-foreground">{t("ADCS Issues")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">13</p><p className="text-xs text-muted-foreground">{t("ESC Types Covered")}</p></CardContent></Card>
      </div>
      <Input placeholder={t("Search paths...")} value={search} onChange={(e) => setSearch(e.target.value)} className="max-w-sm" />
      <div className="grid gap-3">{filtered.map((path)=>(
        <Card key={path.id}><CardContent className="py-3"><div className="flex items-center justify-between"><div className="flex items-center gap-4"><GitBranchIcon className="h-5 w-5 text-muted-foreground" /><div><p className="font-medium">{path.name}</p><div className="flex items-center gap-2 mt-1"><Badge className={riskColors[path.risk]||""}>{path.risk}</Badge><Badge variant="outline">{path.hops} hops</Badge>{path.adcsEsc&&<Badge className="bg-red-500/10 text-red-400">{path.adcsEsc}</Badge>}<span className="text-xs text-muted-foreground">{path.source} → {path.target}</span></div><div className="flex flex-wrap gap-1 mt-1">{path.techniques.map((tech)=><Badge key={tech} variant="outline" className="text-xs">{tech}</Badge>)}</div></div></div><Button size="sm"><PlayIcon className="h-4 w-4 mr-1" />{t("Execute")}</Button></div></CardContent></Card>
      ))}</div>
    </div>
  );
}
