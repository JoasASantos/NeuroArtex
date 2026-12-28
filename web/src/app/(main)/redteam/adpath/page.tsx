"use client";

import * as React from "react";
import {
  ArrowRightIcon,
  DatabaseIcon,
  DownloadIcon,
  FlagIcon,
  GitBranchIcon,
  NetworkIcon,
  PlayIcon,
  PlusIcon,
  SearchIcon,
  ServerIcon,
  TargetIcon,
  UploadIcon,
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
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

type TabId = "paths" | "targets" | "techniques" | "bloodhound";

interface AttackPath {
  id: string;
  start: string;
  target: string;
  hops: number;
  detectionRisk: "low" | "medium" | "high" | "critical";
  techniques: string[];
  domain: string;
}

interface HighValueTarget {
  name: string;
  type: string;
  priority: "critical" | "high" | "medium";
  description: string;
  pathCount: number;
}

interface ADTechnique {
  name: string;
  id: string;
  category: string;
  description: string;
  prerequisites: string[];
  detectionRisk: "low" | "medium" | "high";
  impact: "domain_admin" | "privilege_escalation" | "persistence" | "lateral_movement";
}

const MOCK_PATHS: AttackPath[] = [
  { id: "AP-001", start: "web-user@CORP", target: "DA@CORP.LOCAL", hops: 4, detectionRisk: "medium", techniques: ["Kerberoasting", "RBCD", "DCSync"], domain: "corp.local" },
  { id: "AP-002", start: "srv-admin@CORP", target: "Exchange Servers", hops: 2, detectionRisk: "low", techniques: ["WriteDACL", "AddMember"], domain: "corp.local" },
  { id: "AP-003", start: "helpdesk@CORP", target: "ADCS (ESC1)", hops: 3, detectionRisk: "high", techniques: ["ADCS ESC1", "Pass-the-Cert"], domain: "corp.local" },
  { id: "AP-004", start: "dev-user@DEV", target: "DA@CORP.LOCAL", hops: 6, detectionRisk: "critical", techniques: ["AS-REP Roast", "Forest Trust", "SID History"], domain: "dev.corp.local" },
  { id: "AP-005", start: "svc-backup@CORP", target: "LAPS Passwords", hops: 1, detectionRisk: "low", techniques: ["ReadLAPSPassword"], domain: "corp.local" },
  { id: "AP-006", start: "user01@CORP", target: "DA@CORP.LOCAL", hops: 5, detectionRisk: "medium", techniques: ["Shadow Credentials", "S4U2Self", "DCSync"], domain: "corp.local" },
];

const MOCK_TARGETS: HighValueTarget[] = [
  { name: "Domain Admins", type: "Group", priority: "critical", description: "Full control of the domain. Primary objective for privilege escalation.", pathCount: 12 },
  { name: "Exchange Servers", type: "Group", priority: "critical", description: "Exchange servers with WriteDACL on domain object. PrivExchange path.", pathCount: 5 },
  { name: "ADCS (Certificate Authority)", type: "Service", priority: "critical", description: "Active Directory Certificate Services. ESC1-ESC13 attack surface.", pathCount: 8 },
  { name: "LAPS Managed Systems", type: "Policy", priority: "high", description: "Systems with LAPS. ReadLAPSPassword grants local admin access.", pathCount: 15 },
  { name: "GMSA Accounts", type: "Account", priority: "high", description: "Group Managed Service Accounts with elevated privileges.", pathCount: 3 },
  { name: "Tier-0 Assets", type: "Group", priority: "critical", description: "Domain controllers, PKI, and AD tier-0 administrative systems.", pathCount: 7 },
  { name: "Azure AD Connect", type: "Service", priority: "high", description: "Sync service with password hash access. Cloud pivot point.", pathCount: 2 },
  { name: "Backup Operators", type: "Group", priority: "medium", description: "Can backup SAM/NTDS.dit for offline credential extraction.", pathCount: 4 },
];

const MOCK_TECHNIQUES: ADTechnique[] = [
  { name: "Kerberoasting", id: "T1558.003", category: "Credential Access", description: "Request TGS for SPN-registered accounts and crack offline", prerequisites: ["Any domain user"], detectionRisk: "medium", impact: "privilege_escalation" },
  { name: "AS-REP Roasting", id: "T1558.004", category: "Credential Access", description: "Request AS-REP for accounts without pre-authentication", prerequisites: ["User list", "No preauth flag"], detectionRisk: "low", impact: "privilege_escalation" },
  { name: "DCSync", id: "T1003.006", category: "Credential Dumping", description: "Replicate directory changes to extract NTDS password hashes", prerequisites: ["Replicating Directory Changes"], detectionRisk: "high", impact: "domain_admin" },
  { name: "Golden Ticket", id: "T1558.001", category: "Persistence", description: "Forge TGT using KRBTGT hash for unlimited domain access", prerequisites: ["KRBTGT hash"], detectionRisk: "low", impact: "persistence" },
  { name: "ADCS ESC1", id: "ESC1", category: "Privilege Escalation", description: "Enroll in misconfigured cert template allowing SAN specification", prerequisites: ["Enroll rights", "Vulnerable template"], detectionRisk: "low", impact: "domain_admin" },
  { name: "ADCS ESC8", id: "ESC8", category: "Privilege Escalation", description: "NTLM relay to web enrollment endpoint for certificate issuance", prerequisites: ["HTTP enrollment", "Coerce auth"], detectionRisk: "medium", impact: "domain_admin" },
  { name: "RBCD", id: "T1134", category: "Lateral Movement", description: "Write to msDS-AllowedToActOnBehalfOfOtherIdentity for impersonation", prerequisites: ["Write to target"], detectionRisk: "medium", impact: "lateral_movement" },
  { name: "Shadow Credentials", id: "T1556", category: "Persistence", description: "Add Key Credential to msDS-KeyCredentialLink for PKINIT auth", prerequisites: ["Write to target"], detectionRisk: "low", impact: "persistence" },
  { name: "ADCS ESC13", id: "ESC13", category: "Privilege Escalation", description: "Issuance policy OID group link for privilege escalation via cert enrollment", prerequisites: ["Enroll rights", "OID group link"], detectionRisk: "low", impact: "domain_admin" },
];

const riskColor: Record<string, string> = {
  low: "bg-green-500/10 text-green-400",
  medium: "bg-yellow-500/10 text-yellow-400",
  high: "bg-orange-500/10 text-orange-400",
  critical: "bg-red-500/10 text-red-400",
};

const priorityColor: Record<string, string> = {
  critical: "bg-red-500/10 text-red-400",
  high: "bg-orange-500/10 text-orange-400",
  medium: "bg-yellow-500/10 text-yellow-400",
};

const impactLabel: Record<string, string> = {
  domain_admin: "Domain Admin",
  privilege_escalation: "Priv Esc",
  persistence: "Persistence",
  lateral_movement: "Lateral Movement",
};

export default function ADAttackPathPage() {
  const [activeTab, setActiveTab] = React.useState<TabId>("paths");
  const [search, setSearch] = React.useState("");
  const [neo4jUrl, setNeo4jUrl] = React.useState("bolt://localhost:7687");

  const tabs: { id: TabId; label: string }[] = [
    { id: "paths", label: "Paths" },
    { id: "targets", label: "Targets" },
    { id: "techniques", label: "Techniques" },
    { id: "bloodhound", label: "BloodHound" },
  ];

  const filteredPaths = MOCK_PATHS.filter(
    (p) =>
      !search ||
      p.start.toLowerCase().includes(search.toLowerCase()) ||
      p.target.toLowerCase().includes(search.toLowerCase()) ||
      p.id.toLowerCase().includes(search.toLowerCase()),
  );

  const filteredTechniques = MOCK_TECHNIQUES.filter(
    (tech) =>
      !search ||
      tech.name.toLowerCase().includes(search.toLowerCase()) ||
      tech.id.toLowerCase().includes(search.toLowerCase()),
  );

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t("AD Attack Path Engine")}</h1>
          <p className="text-sm text-muted-foreground">
            {t("Active Directory attack path analysis, high-value targeting, and BloodHound integration")}
          </p>
        </div>
        <Button>
          <PlusIcon className="mr-2 h-4 w-4" />
          {t("New Analysis")}
        </Button>
      </div>

      <div className="grid grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <NetworkIcon className="h-8 w-8 text-primary" />
              <div>
                <p className="text-2xl font-bold">3</p>
                <p className="text-xs text-muted-foreground">{t("Domains Analyzed")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <GitBranchIcon className="h-8 w-8 text-purple-400" />
              <div>
                <p className="text-2xl font-bold">{MOCK_PATHS.length}</p>
                <p className="text-xs text-muted-foreground">{t("Paths Found")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <TargetIcon className="h-8 w-8 text-red-400" />
              <div>
                <p className="text-2xl font-bold">{MOCK_TARGETS.length}</p>
                <p className="text-xs text-muted-foreground">{t("High Value Targets")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <ZapIcon className="h-8 w-8 text-green-400" />
              <div>
                <p className="text-2xl font-bold">1 hop</p>
                <p className="text-xs text-muted-foreground">{t("Shortest Path")}</p>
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
        {activeTab !== "bloodhound" && (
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

      {activeTab === "paths" && (
        <div className="rounded-md border">
          <table className="w-full">
            <thead>
              <tr className="border-b bg-muted/50">
                <th className="p-3 text-left text-sm font-medium">{t("ID")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Start")}</th>
                <th className="p-3 text-center text-sm font-medium"></th>
                <th className="p-3 text-left text-sm font-medium">{t("Target")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Domain")}</th>
                <th className="p-3 text-center text-sm font-medium">{t("Hops")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Techniques")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Risk")}</th>
                <th className="p-3 text-right text-sm font-medium">{t("Actions")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredPaths.map((path) => (
                <tr key={path.id} className="border-b transition-colors hover:bg-muted/30">
                  <td className="p-3 font-mono text-xs text-muted-foreground">{path.id}</td>
                  <td className="p-3 font-mono text-sm">{path.start}</td>
                  <td className="p-3 text-center">
                    <ArrowRightIcon className="mx-auto h-4 w-4 text-muted-foreground" />
                  </td>
                  <td className="p-3 font-mono text-sm font-medium">{path.target}</td>
                  <td className="p-3 text-sm text-muted-foreground">{path.domain}</td>
                  <td className="p-3 text-center font-bold">{path.hops}</td>
                  <td className="p-3">
                    <div className="flex flex-wrap gap-1">
                      {path.techniques.map((tech) => (
                        <Badge key={tech} variant="outline" className="text-xs">{tech}</Badge>
                      ))}
                    </div>
                  </td>
                  <td className="p-3">
                    <Badge className={riskColor[path.detectionRisk]}>{path.detectionRisk}</Badge>
                  </td>
                  <td className="p-3 text-right">
                    <Button size="sm" variant="ghost">
                      <PlayIcon className="h-4 w-4" />
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === "targets" && (
        <div className="grid gap-4 md:grid-cols-2">
          {MOCK_TARGETS.map((target) => (
            <Card key={target.name} className="transition-colors hover:bg-accent/50">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <FlagIcon className="h-4 w-4 text-muted-foreground" />
                    <CardTitle className="text-sm">{target.name}</CardTitle>
                  </div>
                  <Badge className={priorityColor[target.priority]}>{target.priority}</Badge>
                </div>
                <CardDescription>{target.type}</CardDescription>
              </CardHeader>
              <CardContent>
                <p className="text-xs text-muted-foreground">{target.description}</p>
                <div className="mt-3 flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">
                    {target.pathCount} {t("attack paths")}
                  </span>
                  <Button size="sm" variant="outline">
                    <GitBranchIcon className="mr-1 h-3 w-3" />
                    {t("View Paths")}
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {activeTab === "techniques" && (
        <div className="rounded-md border">
          <table className="w-full">
            <thead>
              <tr className="border-b bg-muted/50">
                <th className="p-3 text-left text-sm font-medium">{t("Technique")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("ID")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Category")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Prerequisites")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Risk")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Impact")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredTechniques.map((tech) => (
                <tr key={tech.id} className="border-b transition-colors hover:bg-muted/30">
                  <td className="p-3">
                    <div>
                      <p className="text-sm font-medium">{tech.name}</p>
                      <p className="text-xs text-muted-foreground">{tech.description}</p>
                    </div>
                  </td>
                  <td className="p-3 font-mono text-xs">{tech.id}</td>
                  <td className="p-3">
                    <Badge variant="outline">{tech.category}</Badge>
                  </td>
                  <td className="p-3">
                    <div className="flex flex-wrap gap-1">
                      {tech.prerequisites.map((pre) => (
                        <Badge key={pre} variant="outline" className="text-xs">{pre}</Badge>
                      ))}
                    </div>
                  </td>
                  <td className="p-3">
                    <Badge className={riskColor[tech.detectionRisk]}>{tech.detectionRisk}</Badge>
                  </td>
                  <td className="p-3">
                    <Badge variant="outline">{impactLabel[tech.impact]}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === "bloodhound" && (
        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">{t("Neo4j Connection")}</CardTitle>
              <CardDescription>{t("Configure BloodHound CE / Neo4j database connection")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Neo4j Bolt URL")}</label>
                <Input
                  value={neo4jUrl}
                  onChange={(e) => setNeo4jUrl(e.target.value)}
                  placeholder="bolt://localhost:7687"
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Username")}</label>
                <Input defaultValue="neo4j" />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Password")}</label>
                <Input type="password" placeholder="••••••••" />
              </div>
              <div className="flex gap-2">
                <Button>
                  <DatabaseIcon className="mr-2 h-4 w-4" />
                  {t("Test Connection")}
                </Button>
                <Button variant="outline">
                  <ServerIcon className="mr-2 h-4 w-4" />
                  {t("Save Config")}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">{t("Data Import / Export")}</CardTitle>
              <CardDescription>{t("Import SharpHound/AzureHound data or export paths")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-3">
                <Button className="w-full justify-start" variant="outline">
                  <UploadIcon className="mr-2 h-4 w-4" />
                  {t("Import SharpHound ZIP")}
                </Button>
                <Button className="w-full justify-start" variant="outline">
                  <UploadIcon className="mr-2 h-4 w-4" />
                  {t("Import AzureHound Data")}
                </Button>
                <Button className="w-full justify-start" variant="outline">
                  <DownloadIcon className="mr-2 h-4 w-4" />
                  {t("Export Attack Paths (JSON)")}
                </Button>
                <Button className="w-full justify-start" variant="outline">
                  <DownloadIcon className="mr-2 h-4 w-4" />
                  {t("Export Cypher Queries")}
                </Button>
              </div>
              <div className="rounded-md bg-muted/50 p-3">
                <p className="text-xs text-muted-foreground">
                  {t("Last import: 2024-12-27 — 14,382 nodes, 48,291 edges from corp.local")}
                </p>
              </div>
            </CardContent>
          </Card>

          <Card className="md:col-span-2">
            <CardHeader>
              <CardTitle className="text-lg">{t("Quick Cypher Queries")}</CardTitle>
              <CardDescription>{t("Pre-built queries for common attack path discovery")}</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid gap-2 md:grid-cols-2">
                {[
                  "MATCH p=shortestPath((u:User)-[*1..]->(g:Group {name:'DOMAIN ADMINS'})) RETURN p",
                  "MATCH (u:User {hasspn:true}) RETURN u.name, u.serviceprincipalnames",
                  "MATCH (u:User {dontreqpreauth:true}) RETURN u.name",
                  "MATCH (c:Computer)-[:MemberOf*1..]->(g:Group {name:'DOMAIN CONTROLLERS'}) RETURN c",
                  "MATCH p=(u:User)-[:GenericAll|WriteDacl|WriteOwner*1..]->(g:Group {name:'DOMAIN ADMINS'}) RETURN p",
                  "MATCH (n) WHERE n.unconstraineddelegation=true RETURN n.name, labels(n)",
                ].map((query) => (
                  <div
                    key={query}
                    className="flex items-center gap-2 rounded-md border p-2 transition-colors hover:bg-muted/30"
                  >
                    <code className="flex-1 text-xs text-muted-foreground">{query}</code>
                    <Button size="sm" variant="ghost">
                      <PlayIcon className="h-3 w-3" />
                    </Button>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
