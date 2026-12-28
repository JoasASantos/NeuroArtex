"use client";

import * as React from "react";

import { ArrowRightIcon, PlayIcon, SearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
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

export default function AttackChainsPage() {
  const [search, setSearch] = React.useState("");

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
          <p className="text-muted-foreground">{t("Pre-built multi-step attack chains for autonomous exploitation")}</p>
        </div>
      </div>

      <div className="relative">
        <SearchIcon className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
        <Input
          placeholder={t("Search chains...")}
          className="pl-10"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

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
    </div>
  );
}
