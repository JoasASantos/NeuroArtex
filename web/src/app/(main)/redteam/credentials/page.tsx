"use client";

import * as React from "react";
import {
  AlertTriangleIcon,
  KeyIcon,
  LinkIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  UserIcon,
  ZapIcon,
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

type TabId = "vault" | "analysis" | "spray" | "correlations";

interface Credential {
  id: string;
  username: string;
  domain: string;
  source: string;
  type: "NTLM" | "Cleartext" | "Kerberos" | "Certificate" | "Token" | "SSH Key";
  strength: "weak" | "medium" | "strong" | "unknown";
  lastSeen: string;
}

interface PasswordPattern {
  pattern: string;
  count: number;
  percentage: number;
  examples: string[];
}

interface SprayResult {
  target: string;
  username: string;
  status: "success" | "locked" | "failed" | "timeout";
  protocol: string;
  timestamp: string;
}

interface Correlation {
  username: string;
  services: string[];
  passwordMatch: "exact" | "similar" | "variation";
  riskLevel: "critical" | "high" | "medium";
}

const MOCK_CREDENTIALS: Credential[] = [
  { id: "CRD-001", username: "admin", domain: "corp.local", source: "LSASS Dump", type: "NTLM", strength: "strong", lastSeen: "2024-12-28" },
  { id: "CRD-002", username: "svc-sql", domain: "corp.local", source: "Kerberoast", type: "Cleartext", strength: "weak", lastSeen: "2024-12-28" },
  { id: "CRD-003", username: "j.smith", domain: "corp.local", source: "NTDS.dit", type: "NTLM", strength: "medium", lastSeen: "2024-12-27" },
  { id: "CRD-004", username: "backup-svc", domain: "corp.local", source: "GPP Passwords", type: "Cleartext", strength: "weak", lastSeen: "2024-12-27" },
  { id: "CRD-005", username: "web-admin", domain: "dmz.corp.local", source: "Config File", type: "Cleartext", strength: "weak", lastSeen: "2024-12-26" },
  { id: "CRD-006", username: "deploy", domain: "dev.corp.local", source: "SSH Agent", type: "SSH Key", strength: "strong", lastSeen: "2024-12-26" },
  { id: "CRD-007", username: "Exchange$", domain: "corp.local", source: "DCSync", type: "NTLM", strength: "unknown", lastSeen: "2024-12-25" },
  { id: "CRD-008", username: "k.jones", domain: "corp.local", source: "Credential Guard Bypass", type: "Kerberos", strength: "medium", lastSeen: "2024-12-25" },
  { id: "CRD-009", username: "svc-web", domain: "corp.local", source: "ADCS Certificate", type: "Certificate", strength: "strong", lastSeen: "2024-12-24" },
  { id: "CRD-010", username: "api-token", domain: "cloud.corp.local", source: "Azure Token Cache", type: "Token", strength: "medium", lastSeen: "2024-12-24" },
];

const MOCK_PATTERNS: PasswordPattern[] = [
  { pattern: "Season+Year (e.g., Winter2024)", count: 42, percentage: 18.3, examples: ["Winter2024!", "Summer2024#", "Fall2023$"] },
  { pattern: "CompanyName+Numbers", count: 38, percentage: 16.5, examples: ["Corp123!", "Corp2024#", "CorpAdmin1"] },
  { pattern: "Password+Sequence", count: 29, percentage: 12.6, examples: ["Password1!", "P@ssw0rd", "Password123"] },
  { pattern: "Name+Birth Year", count: 24, percentage: 10.4, examples: ["John1985!", "Sarah90#", "Mike1992$"] },
  { pattern: "Keyboard Walk", count: 18, percentage: 7.8, examples: ["Qwerty123!", "Qaz2wsx", "1qaz@WSX"] },
  { pattern: "Dictionary + Leet", count: 15, percentage: 6.5, examples: ["Adm1n!str@t0r", "S3cur1ty!", "H@ck3r2024"] },
];

const MOCK_SPRAY_RESULTS: SprayResult[] = [
  { target: "mail.corp.local", username: "j.smith", status: "success", protocol: "OWA", timestamp: "2024-12-28 15:42" },
  { target: "vpn.corp.local", username: "k.jones", status: "failed", protocol: "LDAP", timestamp: "2024-12-28 15:41" },
  { target: "rdp-gw.corp.local", username: "admin", status: "locked", protocol: "RDP", timestamp: "2024-12-28 15:40" },
  { target: "citrix.corp.local", username: "svc-sql", status: "success", protocol: "HTTP", timestamp: "2024-12-28 15:39" },
  { target: "ssh.dev.corp.local", username: "deploy", status: "timeout", protocol: "SSH", timestamp: "2024-12-28 15:38" },
  { target: "smb.corp.local", username: "backup-svc", status: "success", protocol: "SMB", timestamp: "2024-12-28 15:37" },
];

const MOCK_CORRELATIONS: Correlation[] = [
  { username: "j.smith", services: ["AD (corp.local)", "OWA", "VPN", "Citrix"], passwordMatch: "exact", riskLevel: "critical" },
  { username: "admin", services: ["AD (corp.local)", "SQL Server", "VMware vCenter"], passwordMatch: "exact", riskLevel: "critical" },
  { username: "svc-sql", services: ["AD (corp.local)", "MSSQL", "SSRS"], passwordMatch: "exact", riskLevel: "high" },
  { username: "k.jones", services: ["AD (corp.local)", "GitHub Enterprise", "Jenkins"], passwordMatch: "similar", riskLevel: "high" },
  { username: "web-admin", services: ["DMZ AD", "Nginx", "Tomcat"], passwordMatch: "variation", riskLevel: "medium" },
  { username: "deploy", services: ["Dev AD", "GitLab", "Docker Registry", "K8s"], passwordMatch: "exact", riskLevel: "critical" },
];

const credTypeColor: Record<string, string> = {
  NTLM: "bg-blue-500/10 text-blue-400",
  Cleartext: "bg-red-500/10 text-red-400",
  Kerberos: "bg-purple-500/10 text-purple-400",
  Certificate: "bg-green-500/10 text-green-400",
  Token: "bg-cyan-500/10 text-cyan-400",
  "SSH Key": "bg-orange-500/10 text-orange-400",
};

const strengthColor: Record<string, string> = {
  weak: "bg-red-500/10 text-red-400",
  medium: "bg-yellow-500/10 text-yellow-400",
  strong: "bg-green-500/10 text-green-400",
  unknown: "bg-gray-500/10 text-gray-400",
};

const sprayStatusColor: Record<string, string> = {
  success: "bg-green-500/10 text-green-400",
  failed: "bg-gray-500/10 text-gray-400",
  locked: "bg-red-500/10 text-red-400",
  timeout: "bg-yellow-500/10 text-yellow-400",
};

const correlationRiskColor: Record<string, string> = {
  critical: "bg-red-500/10 text-red-400",
  high: "bg-orange-500/10 text-orange-400",
  medium: "bg-yellow-500/10 text-yellow-400",
};

const matchColor: Record<string, string> = {
  exact: "text-red-400",
  similar: "text-orange-400",
  variation: "text-yellow-400",
};

export default function CredentialIntelligencePage() {
  const [activeTab, setActiveTab] = React.useState<TabId>("vault");
  const [search, setSearch] = React.useState("");
  const [sprayProtocol, setSprayProtocol] = React.useState("SMB");
  const [sprayDelay, setSprayDelay] = React.useState(30);
  const [sprayLockout, setSprayLockout] = React.useState(5);
  const [importOpen, setImportOpen] = React.useState(false);
  const [importData, setImportData] = React.useState({ format: "ntds", domain: "", content: "" });

  const tabs: { id: TabId; label: string }[] = [
    { id: "vault", label: "Vault" },
    { id: "analysis", label: "Analysis" },
    { id: "spray", label: "Spray" },
    { id: "correlations", label: "Correlations" },
  ];

  const filteredCreds = MOCK_CREDENTIALS.filter(
    (c) =>
      !search ||
      c.username.toLowerCase().includes(search.toLowerCase()) ||
      c.domain.toLowerCase().includes(search.toLowerCase()) ||
      c.source.toLowerCase().includes(search.toLowerCase()),
  );

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t("Credential Intelligence")}</h1>
          <p className="text-sm text-muted-foreground">
            {t("Credential vault, password analysis, spray campaigns, and cross-service correlation")}
          </p>
        </div>
        <Dialog open={importOpen} onOpenChange={setImportOpen}>
          <DialogTrigger asChild>
            <Button>
              <PlusIcon className="mr-2 h-4 w-4" />
              {t("Import Credentials")}
            </Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{t("Import Credentials")}</DialogTitle></DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="grid gap-2"><Label>{t("Format")}</Label>
                <Select value={importData.format} onValueChange={(v) => setImportData({ ...importData, format: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ntds">NTDS.dit (NTLM hashes)</SelectItem>
                    <SelectItem value="secretsdump">Secretsdump output</SelectItem>
                    <SelectItem value="mimikatz">Mimikatz logonpasswords</SelectItem>
                    <SelectItem value="hashcat">Hashcat potfile</SelectItem>
                    <SelectItem value="csv">CSV (user:pass:domain)</SelectItem>
                    <SelectItem value="kerberoast">Kerberoast hashes</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-2"><Label>{t("Domain (optional)")}</Label><Input placeholder="CORP.LOCAL" value={importData.domain} onChange={(e) => setImportData({ ...importData, domain: e.target.value })} /></div>
              <div className="grid gap-2"><Label>{t("Paste Credentials or Upload File")}</Label><Textarea className="font-mono text-xs min-h-[120px]" placeholder={"CORP\\\\admin:aad3b435b51404eeaad3b435b51404ee:...\nCORP\\\\user1:..."} value={importData.content} onChange={(e) => setImportData({ ...importData, content: e.target.value })} /></div>
              <Button onClick={() => { console.log("Import credentials:", importData); setImportOpen(false); setImportData({ format: "ntds", domain: "", content: "" }); }}>{t("Import")}</Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>

      <div className="grid grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <KeyIcon className="h-8 w-8 text-primary" />
              <div>
                <p className="text-2xl font-bold">{MOCK_CREDENTIALS.length}</p>
                <p className="text-xs text-muted-foreground">{t("Credentials Collected")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <LinkIcon className="h-8 w-8 text-purple-400" />
              <div>
                <p className="text-2xl font-bold">{MOCK_CORRELATIONS.length}</p>
                <p className="text-xs text-muted-foreground">{t("Correlations")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <ZapIcon className="h-8 w-8 text-cyan-400" />
              <div>
                <p className="text-2xl font-bold">3</p>
                <p className="text-xs text-muted-foreground">{t("Spray Campaigns")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <AlertTriangleIcon className="h-8 w-8 text-red-400" />
              <div>
                <p className="text-2xl font-bold">
                  {MOCK_CREDENTIALS.filter((c) => c.strength === "weak").length}
                </p>
                <p className="text-xs text-muted-foreground">{t("Weak Passwords")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="flex items-center gap-3">
        <div className="flex rounded-md border">
          {tabs.map((tab) => (
            <Button
              key={tab.id}
              variant={activeTab === tab.id ? "secondary" : "ghost"}
              size="sm"
              onClick={() => setActiveTab(tab.id)}
            >
              {t(tab.label)}
            </Button>
          ))}
        </div>
        {(activeTab === "vault" || activeTab === "correlations") && (
          <div className="relative flex-1">
            <SearchIcon className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder={t("Search...")}
              className="pl-10"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        )}
      </div>

      {activeTab === "vault" && (
        <div className="rounded-md border">
          <table className="w-full">
            <thead>
              <tr className="border-b bg-muted/50">
                <th className="p-3 text-left text-sm font-medium">{t("ID")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Username")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Domain")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Source")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Type")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Strength")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Last Seen")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredCreds.map((cred) => (
                <tr key={cred.id} className="border-b transition-colors hover:bg-muted/30">
                  <td className="p-3 font-mono text-xs text-muted-foreground">{cred.id}</td>
                  <td className="p-3">
                    <div className="flex items-center gap-2">
                      <UserIcon className="h-4 w-4 text-muted-foreground" />
                      <span className="font-mono text-sm">{cred.username}</span>
                    </div>
                  </td>
                  <td className="p-3 text-sm text-muted-foreground">{cred.domain}</td>
                  <td className="p-3">
                    <Badge variant="outline" className="text-xs">{cred.source}</Badge>
                  </td>
                  <td className="p-3">
                    <Badge className={credTypeColor[cred.type]}>{cred.type}</Badge>
                  </td>
                  <td className="p-3">
                    <Badge className={strengthColor[cred.strength]}>{cred.strength}</Badge>
                  </td>
                  <td className="p-3 text-xs text-muted-foreground">{cred.lastSeen}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === "analysis" && (
        <div className="space-y-6">
          <div className="grid grid-cols-3 gap-4">
            <Card>
              <CardContent className="pt-6 text-center">
                <p className="text-3xl font-bold text-red-400">42.4%</p>
                <p className="text-sm text-muted-foreground">{t("Weak Passwords")}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <p className="text-3xl font-bold text-yellow-400">3.2</p>
                <p className="text-sm text-muted-foreground">{t("Avg Entropy (bits/char)")}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <p className="text-3xl font-bold text-orange-400">28.7%</p>
                <p className="text-sm text-muted-foreground">{t("Reused Passwords")}</p>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">{t("Password Patterns Detected")}</CardTitle>
              <CardDescription>{t("Common patterns found across collected credentials")}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {MOCK_PATTERNS.map((pattern) => (
                  <div key={pattern.pattern} className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-medium">{pattern.pattern}</span>
                      <span className="text-sm text-muted-foreground">
                        {pattern.count} ({pattern.percentage}%)
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-muted">
                      <div
                        className="h-2 rounded-full bg-primary"
                        style={{ width: `${pattern.percentage}%` }}
                      />
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {pattern.examples.map((ex) => (
                        <Badge key={ex} variant="outline" className="font-mono text-xs">
                          {ex}
                        </Badge>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {activeTab === "spray" && (
        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">{t("Spray Configuration")}</CardTitle>
              <CardDescription>{t("Configure password spray parameters")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Target Hosts")}</label>
                <Input placeholder="e.g., 10.10.10.0/24, mail.corp.local" />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Protocol")}</label>
                <div className="flex flex-wrap gap-2">
                  {["SMB", "LDAP", "OWA", "RDP", "SSH", "HTTP", "WinRM", "MSSQL"].map((proto) => (
                    <Button
                      key={proto}
                      variant={sprayProtocol === proto ? "default" : "outline"}
                      size="sm"
                      onClick={() => setSprayProtocol(proto)}
                    >
                      {proto}
                    </Button>
                  ))}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">{t("Lockout Threshold")}</label>
                  <Input
                    type="number"
                    min={1}
                    value={sprayLockout}
                    onChange={(e) => setSprayLockout(Number(e.target.value))}
                  />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">{t("Delay (seconds)")}</label>
                  <Input
                    type="number"
                    min={0}
                    value={sprayDelay}
                    onChange={(e) => setSprayDelay(Number(e.target.value))}
                  />
                </div>
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Password List")}</label>
                <Input placeholder="e.g., Winter2024!, Corp123!, Password1!" />
              </div>
              <div className="flex gap-2">
                <Button>
                  <PlayIcon className="mr-2 h-4 w-4" />
                  {t("Start Spray")}
                </Button>
                <Button variant="outline">
                  <RefreshCwIcon className="mr-2 h-4 w-4" />
                  {t("Generate Passwords")}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">{t("Recent Spray Results")}</CardTitle>
              <CardDescription>{t("Latest credential spray campaign results")}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {MOCK_SPRAY_RESULTS.map((result, i) => (
                  <div
                    key={i}
                    className="flex items-center justify-between rounded-md border p-3 transition-colors hover:bg-muted/30"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-sm">{result.username}</span>
                        <span className="text-xs text-muted-foreground">@</span>
                        <span className="text-sm text-muted-foreground">{result.target}</span>
                      </div>
                      <div className="mt-1 flex items-center gap-2">
                        <Badge variant="outline" className="text-xs">{result.protocol}</Badge>
                        <span className="text-xs text-muted-foreground">{result.timestamp}</span>
                      </div>
                    </div>
                    <Badge className={sprayStatusColor[result.status]}>{result.status}</Badge>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {activeTab === "correlations" && (
        <div className="space-y-4">
          {MOCK_CORRELATIONS.filter(
            (c) =>
              !search ||
              c.username.toLowerCase().includes(search.toLowerCase()) ||
              c.services.some((s) => s.toLowerCase().includes(search.toLowerCase())),
          ).map((corr) => (
            <Card key={corr.username}>
              <CardContent className="py-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-4">
                    <div className="flex h-10 w-10 items-center justify-center rounded-full bg-primary/10">
                      <UserIcon className="h-5 w-5 text-primary" />
                    </div>
                    <div>
                      <p className="font-mono text-sm font-medium">{corr.username}</p>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {corr.services.map((svc) => (
                          <Badge key={svc} variant="outline" className="text-xs">{svc}</Badge>
                        ))}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="text-right">
                      <p className="text-xs text-muted-foreground">{t("Password Match")}</p>
                      <p className={`text-sm font-bold ${matchColor[corr.passwordMatch]}`}>
                        {corr.passwordMatch}
                      </p>
                    </div>
                    <Badge className={correlationRiskColor[corr.riskLevel]}>{corr.riskLevel}</Badge>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
