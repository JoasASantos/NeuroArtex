"use client";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { KeyIcon, DatabaseIcon, RefreshCwIcon, AlertTriangleIcon, UserIcon, LinkIcon } from "lucide-react";

interface CredEntry { id: string; username: string; domain: string; type: string; source: string; reuse: number; services: string[]; risk: string; }
const mockCreds: CredEntry[] = [
  { id: "1", username: "admin", domain: "corp.local", type: "NTLM Hash", source: "LSASS dump", reuse: 3, services: ["rdp","smb","winrm"], risk: "critical" },
  { id: "2", username: "svc_sql", domain: "corp.local", type: "Cleartext", source: "SYSVOL script", reuse: 2, services: ["mssql","smb"], risk: "high" },
  { id: "3", username: "john.doe", domain: "corp.local", type: "Kerberos TGT", source: "Kerberoast", reuse: 1, services: ["http"], risk: "medium" },
  { id: "4", username: "backup_sa", domain: "", type: "API Key", source: "Config file", reuse: 4, services: ["aws_s3","aws_ec2","aws_iam","backup"], risk: "critical" },
  { id: "5", username: "root", domain: "", type: "SSH Key", source: "id_rsa found", reuse: 2, services: ["ssh"], risk: "high" },
];
const riskColors: Record<string,string> = { medium: "bg-yellow-500/10 text-yellow-400", high: "bg-orange-500/10 text-orange-400", critical: "bg-red-500/10 text-red-400" };
const typeColors: Record<string,string> = { "NTLM Hash": "bg-purple-500/10 text-purple-400", "Cleartext": "bg-red-500/10 text-red-400", "Kerberos TGT": "bg-blue-500/10 text-blue-400", "API Key": "bg-orange-500/10 text-orange-400", "SSH Key": "bg-green-500/10 text-green-400" };

export default function CredentialIntelPage() {
  const [search, setSearch] = React.useState("");
  const filtered = mockCreds.filter((c) => !search || c.username.toLowerCase().includes(search.toLowerCase()) || c.domain.toLowerCase().includes(search.toLowerCase()));
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div><h1 className="text-2xl font-bold">{t("Credential Intelligence")}</h1><p className="text-sm text-muted-foreground">{t("Cross-service correlation, smart spraying with lockout awareness, and certificate abuse")}</p></div>
        <Button><RefreshCwIcon className="mr-2 h-4 w-4" />{t("Correlate All")}</Button>
      </div>
      <div className="grid grid-cols-4 gap-4">
        <Card><CardContent className="pt-6"><div className="flex items-center gap-3"><KeyIcon className="h-8 w-8 text-primary" /><div><p className="text-2xl font-bold">{mockCreds.length}</p><p className="text-xs text-muted-foreground">{t("Credentials Found")}</p></div></div></CardContent></Card>
        <Card><CardContent className="pt-6"><div className="flex items-center gap-3"><LinkIcon className="h-8 w-8 text-purple-400" /><div><p className="text-2xl font-bold">{mockCreds.reduce((s,c)=>s+c.reuse,0)}</p><p className="text-xs text-muted-foreground">{t("Reuse Instances")}</p></div></div></CardContent></Card>
        <Card><CardContent className="pt-6"><div className="flex items-center gap-3"><AlertTriangleIcon className="h-8 w-8 text-red-400" /><div><p className="text-2xl font-bold">{mockCreds.filter(c=>c.risk==="critical").length}</p><p className="text-xs text-muted-foreground">{t("Critical Risk")}</p></div></div></CardContent></Card>
        <Card><CardContent className="pt-6"><div className="flex items-center gap-3"><DatabaseIcon className="h-8 w-8 text-cyan-400" /><div><p className="text-2xl font-bold">5</p><p className="text-xs text-muted-foreground">{t("Sources")}</p></div></div></CardContent></Card>
      </div>
      <Input placeholder={t("Search credentials...")} value={search} onChange={(e) => setSearch(e.target.value)} className="max-w-sm" />
      <div className="grid gap-3">{filtered.map((cred)=>(
        <Card key={cred.id}><CardContent className="py-3"><div className="flex items-center justify-between"><div className="flex items-center gap-4"><UserIcon className="h-5 w-5 text-muted-foreground" /><div><p className="font-mono font-medium">{cred.domain ? `${cred.domain}\\${cred.username}` : cred.username}</p><div className="flex items-center gap-2 mt-1"><Badge className={typeColors[cred.type]||"bg-gray-500/10 text-gray-400"}>{cred.type}</Badge><Badge className={riskColors[cred.risk]||""}>{cred.risk}</Badge><Badge variant="outline">{cred.source}</Badge></div></div></div><div className="flex items-center gap-4"><div className="text-right"><p className="text-xs text-muted-foreground">{t("Reuse")}</p><p className="text-lg font-bold">{cred.reuse}x</p></div><div className="text-right"><p className="text-xs text-muted-foreground">{t("Services")}</p><div className="flex flex-wrap gap-1">{cred.services.map((s)=><Badge key={s} variant="outline" className="text-xs">{s}</Badge>)}</div></div><Button size="sm">{t("Spray")}</Button></div></div></CardContent></Card>
      ))}</div>
    </div>
  );
}
