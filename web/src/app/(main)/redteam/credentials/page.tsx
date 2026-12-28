"use client";

import * as React from "react";

import { KeyIcon, LockIcon, ShieldIcon, SprayCanIcon, TicketIcon, ZapIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

const MOCK_CREDENTIALS = [
  { id: "c-1", username: "admin", domain: "corp.local", type: "ntlm", source: "LSASS Dump (DC01)", timestamp: "2024-12-28T10:30:00Z", valid: true },
  { id: "c-2", username: "svc-sql", domain: "corp.local", type: "plaintext", source: "Group Policy Preferences", timestamp: "2024-12-28T10:15:00Z", valid: true },
  { id: "c-3", username: "jsmith", domain: "corp.local", type: "kerberos", source: "Kerberoast (SPN)", timestamp: "2024-12-28T09:45:00Z", valid: true },
  { id: "c-4", username: "DA-Admin", domain: "corp.local", type: "ntlm", source: "DCSync", timestamp: "2024-12-28T11:00:00Z", valid: true },
  { id: "c-5", username: "web-app-sa", domain: "azure", type: "token", source: "IMDS Token Theft", timestamp: "2024-12-28T08:30:00Z", valid: false },
  { id: "c-6", username: "admin", domain: "corp.local", type: "certificate", source: "ADCS ESC1 (Certipy)", timestamp: "2024-12-28T11:30:00Z", valid: true },
];

const SPRAY_CONFIG = { protocol: "SMB", targetCount: 247, passwords: ["Summer2024!", "Welcome1!", "Password123", "Corp2024!"], delay: 30, jitter: 15, status: "idle" };

const CERT_ABUSE_TECHNIQUES = [
  { id: "ca-1", name: "Shadow Credentials", desc: "Add msDS-KeyCredentialLink to target for PKINIT auth", status: "available" },
  { id: "ca-2", name: "UnPAC the Hash", desc: "Recover NT hash from PKINIT certificate authentication", status: "available" },
  { id: "ca-3", name: "Certipy ESC1 Exploit", desc: "Request certificate with SAN for target user", status: "ready" },
  { id: "ca-4", name: "Golden Certificate", desc: "Forge certificates with stolen CA private key", status: "requires-ca-key" },
  { id: "ca-5", name: "RBCD via Certificate", desc: "Resource-based constrained delegation with cert auth", status: "available" },
];

const TOKEN_REPLAY_LOG = [
  { time: "11:32:15", action: "Captured Kerberos TGT", target: "DA-Admin", result: "success" },
  { time: "11:32:18", action: "Pass-the-Ticket to DC01", target: "DC01.corp.local", result: "success" },
  { time: "11:32:22", action: "DCSync replication", target: "corp.local", result: "success" },
  { time: "11:32:45", action: "Silver Ticket for CIFS", target: "FILE-SRV", result: "success" },
  { time: "11:33:01", action: "Overpass-the-Hash", target: "svc-sql", result: "pending" },
];

function CredTypeBadge({ type }: { type: string }) {
  const colors: Record<string, string> = { plaintext: "bg-red-500/10 text-red-500", ntlm: "bg-orange-500/10 text-orange-500", kerberos: "bg-purple-500/10 text-purple-500", certificate: "bg-blue-500/10 text-blue-500", token: "bg-green-500/10 text-green-500" };
  return <span className={`rounded px-1.5 py-0.5 font-mono text-xs font-semibold ${colors[type] ?? ""}`}>{type}</span>;
}

export default function CredentialIntelligencePage() {
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Credential Intelligence")}</h1>
          <p className="text-muted-foreground">{t("Harvest, manage, and replay credentials across the engagement")}</p>
        </div>
        <Button><KeyIcon className="mr-2 h-4 w-4" />{t("Add Credential")}</Button>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Credentials")}</CardTitle><KeyIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{MOCK_CREDENTIALS.length}</div><p className="text-muted-foreground text-xs">{t("harvested credentials")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Valid")}</CardTitle><ShieldIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{MOCK_CREDENTIALS.filter((c) => c.valid).length}</div><p className="text-muted-foreground text-xs">{t("verified valid")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Spray Targets")}</CardTitle><SprayCanIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{SPRAY_CONFIG.targetCount}</div><p className="text-muted-foreground text-xs">{t("accounts in scope")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Token Replays")}</CardTitle><TicketIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{TOKEN_REPLAY_LOG.length}</div><p className="text-muted-foreground text-xs">{t("replay operations")}</p></CardContent></Card>
      </div>

      <Card>
        <CardHeader><CardTitle>{t("Credential Store")}</CardTitle><CardDescription>{t("All harvested credentials from the engagement")}</CardDescription></CardHeader>
        <CardContent>
          <div className="space-y-3">
            {MOCK_CREDENTIALS.map((cred) => (
              <div key={cred.id} className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50">
                <div className="flex items-center gap-4">
                  <KeyIcon className={`h-5 w-5 ${cred.valid ? "text-green-500" : "text-red-500"}`} />
                  <div><p className="font-medium">{cred.domain}\{cred.username}</p><p className="text-muted-foreground text-sm">{cred.source}</p></div>
                </div>
                <div className="flex items-center gap-3">
                  <CredTypeBadge type={cred.type} />
                  <Badge variant={cred.valid ? "default" : "destructive"}>{cred.valid ? "Valid" : "Expired"}</Badge>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>{t("Password Spray Configuration")}</CardTitle><CardDescription>{t("Configure and launch credential spraying campaigns")}</CardDescription></CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="flex items-center justify-between rounded-lg border p-3"><span className="text-sm">{t("Protocol")}</span><Badge variant="outline">{SPRAY_CONFIG.protocol}</Badge></div>
              <div className="flex items-center justify-between rounded-lg border p-3"><span className="text-sm">{t("Targets")}</span><Badge variant="secondary">{SPRAY_CONFIG.targetCount} accounts</Badge></div>
              <div className="flex items-center justify-between rounded-lg border p-3"><span className="text-sm">{t("Delay / Jitter")}</span><Badge variant="outline">{SPRAY_CONFIG.delay}s +/- {SPRAY_CONFIG.jitter}s</Badge></div>
              <div className="rounded-lg border p-3">
                <p className="mb-2 font-medium text-sm">{t("Password List")}</p>
                <div className="flex flex-wrap gap-1">{SPRAY_CONFIG.passwords.map((pw) => <Badge key={pw} variant="outline" className="font-mono text-xs">{pw}</Badge>)}</div>
              </div>
              <Button className="w-full"><ZapIcon className="mr-2 h-4 w-4" />{t("Launch Spray")}</Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>{t("Certificate Abuse Techniques")}</CardTitle><CardDescription>{t("ADCS and certificate-based attack methods")}</CardDescription></CardHeader>
          <CardContent>
            <div className="space-y-2">
              {CERT_ABUSE_TECHNIQUES.map((ca) => (
                <div key={ca.id} className="rounded-lg border p-3 transition-colors hover:bg-accent/50">
                  <div className="flex items-center justify-between"><p className="font-medium text-sm">{ca.name}</p><Badge variant={ca.status === "ready" ? "default" : ca.status === "available" ? "secondary" : "outline"}>{ca.status}</Badge></div>
                  <p className="mt-1 text-muted-foreground text-xs">{ca.desc}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader><CardTitle>{t("Token Replay Log")}</CardTitle><CardDescription>{t("Kerberos ticket and token replay operations")}</CardDescription></CardHeader>
        <CardContent>
          <div className="space-y-2">
            {TOKEN_REPLAY_LOG.map((entry, i) => (
              <div key={i} className="flex items-center justify-between rounded-lg border p-3 transition-colors hover:bg-accent/50">
                <div className="flex items-center gap-4">
                  <span className="font-mono text-muted-foreground text-xs">{entry.time}</span>
                  <div><p className="font-medium text-sm">{entry.action}</p><p className="text-muted-foreground text-xs">{entry.target}</p></div>
                </div>
                <Badge variant={entry.result === "success" ? "default" : "secondary"}>{entry.result}</Badge>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
