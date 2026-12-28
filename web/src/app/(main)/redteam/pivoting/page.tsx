"use client";

import * as React from "react";

import { ArrowRightIcon, CrosshairIcon, NetworkIcon, RadioIcon, RouteIcon, ShieldIcon, ZapIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

const TUNNEL_TYPES = [
  { id: "socks5", label: "SOCKS5 Proxy", desc: "Full TCP proxy through pivot" },
  { id: "ssh", label: "SSH Tunnel (-L/-R/-D)", desc: "Encrypted port forwarding" },
  { id: "chisel", label: "Chisel", desc: "HTTP-tunneled TCP/UDP" },
  { id: "ligolo", label: "Ligolo-ng", desc: "TUN interface over websocket" },
  { id: "rpivot", label: "rPivot", desc: "Reverse SOCKS proxy" },
  { id: "dnscat2", label: "DNSCat2", desc: "C2 and tunnel over DNS" },
];

const MOCK_NODES = [
  { id: "n-1", hostname: "ATTACKER", ip: "10.10.14.5", os: "Kali Linux", subnet: "10.10.14.0/24", compromised: true, hvt: false, services: ["SSH", "HTTP"] },
  { id: "n-2", hostname: "WEB-DMZ-01", ip: "172.16.1.10", os: "Ubuntu 22.04", subnet: "172.16.1.0/24", compromised: true, hvt: false, services: ["HTTP", "HTTPS", "SSH"] },
  { id: "n-3", hostname: "APP-INT-01", ip: "192.168.10.20", os: "Windows Server 2022", subnet: "192.168.10.0/24", compromised: true, hvt: false, services: ["RDP", "SMB", "WinRM"] },
  { id: "n-4", hostname: "DB-INT-01", ip: "192.168.10.50", os: "Windows Server 2019", subnet: "192.168.10.0/24", compromised: false, hvt: true, services: ["MSSQL", "SMB"] },
  { id: "n-5", hostname: "DC01", ip: "192.168.20.1", os: "Windows Server 2022", subnet: "192.168.20.0/24", compromised: false, hvt: true, services: ["LDAP", "Kerberos", "DNS", "SMB"] },
];

const MOCK_PIVOTS = [
  { id: "pv-1", from: "ATTACKER", to: "WEB-DMZ-01", method: "SSH Key Auth", tunnel: "SSH Tunnel", status: "active" as const, latency: "12ms" },
  { id: "pv-2", from: "WEB-DMZ-01", to: "APP-INT-01", method: "WinRM (creds)", tunnel: "Chisel", status: "active" as const, latency: "28ms" },
  { id: "pv-3", from: "APP-INT-01", to: "DB-INT-01", method: "MSSQL xp_cmdshell", tunnel: "SOCKS5", status: "planned" as const, latency: "—" },
  { id: "pv-4", from: "APP-INT-01", to: "DC01", method: "DCSync via DA", tunnel: "Ligolo-ng", status: "planned" as const, latency: "—" },
];

function StatusDot({ status }: { status: string }) {
  const color = status === "active" ? "bg-green-500" : status === "planned" ? "bg-yellow-500" : "bg-red-500";
  return <span className={`inline-block h-2.5 w-2.5 rounded-full ${color}`} />;
}

export default function AutonomousPivotingPage() {
  const [selectedTunnel, setSelectedTunnel] = React.useState("chisel");
  const compromised = MOCK_NODES.filter((n) => n.compromised).length;
  const hvts = MOCK_NODES.filter((n) => n.hvt).length;

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Autonomous Pivoting")}</h1>
          <p className="text-muted-foreground">{t("Map internal networks, identify high-value targets, and manage pivot chains")}</p>
        </div>
        <Button><ZapIcon className="mr-2 h-4 w-4" />{t("Auto-Pivot")}</Button>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Network Nodes")}</CardTitle><NetworkIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{MOCK_NODES.length}</div><p className="text-muted-foreground text-xs">{t("discovered hosts")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Compromised")}</CardTitle><ShieldIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{compromised}</div><p className="text-muted-foreground text-xs">{t("hosts owned")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("HVTs")}</CardTitle><CrosshairIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{hvts}</div><p className="text-muted-foreground text-xs">{t("high value targets")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Active Pivots")}</CardTitle><RouteIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{MOCK_PIVOTS.filter((p) => p.status === "active").length}</div><p className="text-muted-foreground text-xs">{t("tunnel connections")}</p></CardContent></Card>
      </div>

      <Card>
        <CardHeader><CardTitle>{t("Network Map")}</CardTitle><CardDescription>{t("Visual topology of discovered networks and pivot paths")}</CardDescription></CardHeader>
        <CardContent>
          <div className="flex items-center justify-center rounded-lg border border-dashed p-8">
            <svg width="600" height="180" viewBox="0 0 600 180" className="text-muted-foreground">
              <circle cx="60" cy="90" r="25" fill="none" stroke="hsl(142 76% 36%)" strokeWidth="2" />
              <text x="60" y="93" textAnchor="middle" fontSize="9" fill="currentColor">ATTACKER</text>
              <circle cx="200" cy="90" r="25" fill="none" stroke="hsl(142 76% 36%)" strokeWidth="2" />
              <text x="200" y="93" textAnchor="middle" fontSize="9" fill="currentColor">WEB-DMZ</text>
              <circle cx="350" cy="60" r="25" fill="none" stroke="hsl(142 76% 36%)" strokeWidth="2" />
              <text x="350" y="63" textAnchor="middle" fontSize="9" fill="currentColor">APP-INT</text>
              <circle cx="350" cy="140" r="25" fill="none" stroke="hsl(0 72% 51%)" strokeWidth="2" strokeDasharray="4" />
              <text x="350" y="143" textAnchor="middle" fontSize="9" fill="hsl(0 72% 51%)">DB-INT</text>
              <circle cx="510" cy="90" r="30" fill="none" stroke="hsl(0 72% 51%)" strokeWidth="3" />
              <text x="510" y="88" textAnchor="middle" fontSize="9" fill="hsl(0 72% 51%)">DC01</text>
              <text x="510" y="100" textAnchor="middle" fontSize="7" fill="hsl(0 72% 51%)">HVT</text>
              <line x1="85" y1="90" x2="175" y2="90" stroke="hsl(142 76% 36%)" strokeWidth="2" />
              <line x1="225" y1="85" x2="325" y2="65" stroke="hsl(142 76% 36%)" strokeWidth="2" />
              <line x1="350" y1="85" x2="350" y2="115" stroke="hsl(45 93% 47%)" strokeWidth="1.5" strokeDasharray="4" />
              <line x1="375" y1="60" x2="480" y2="85" stroke="hsl(45 93% 47%)" strokeWidth="1.5" strokeDasharray="4" />
            </svg>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>{t("High Value Targets")}</CardTitle><CardDescription>{t("Priority targets for lateral movement")}</CardDescription></CardHeader>
          <CardContent>
            <div className="space-y-3">
              {MOCK_NODES.filter((n) => n.hvt).map((node) => (
                <div key={node.id} className="rounded-lg border border-red-500/20 bg-red-500/5 p-4">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3"><CrosshairIcon className="h-5 w-5 text-red-500" /><div><p className="font-semibold">{node.hostname}</p><p className="text-muted-foreground text-sm">{node.ip} · {node.os}</p></div></div>
                    <Badge variant="destructive">HVT</Badge>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">{node.services.map((svc) => <Badge key={svc} variant="outline" className="text-xs">{svc}</Badge>)}</div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>{t("Tunnel Methods")}</CardTitle><CardDescription>{t("Select tunneling technique for pivot connections")}</CardDescription></CardHeader>
          <CardContent>
            <div className="space-y-2">
              {TUNNEL_TYPES.map((tun) => (
                <button key={tun.id} onClick={() => setSelectedTunnel(tun.id)} className={`flex w-full items-center justify-between rounded-lg border p-3 text-left transition-colors hover:bg-accent/50 ${selectedTunnel === tun.id ? "border-primary bg-accent" : ""}`}>
                  <div><p className="font-medium text-sm">{tun.label}</p><p className="text-muted-foreground text-xs">{tun.desc}</p></div>
                  {selectedTunnel === tun.id && <RadioIcon className="h-4 w-4 text-primary" />}
                </button>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader><CardTitle>{t("Pivot Chain")}</CardTitle><CardDescription>{t("Current and planned pivot connections")}</CardDescription></CardHeader>
        <CardContent>
          <div className="space-y-3">
            {MOCK_PIVOTS.map((pv) => (
              <div key={pv.id} className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50">
                <div className="flex items-center gap-4">
                  <StatusDot status={pv.status} />
                  <div><p className="font-medium">{pv.from} <ArrowRightIcon className="inline h-3 w-3 text-muted-foreground" /> {pv.to}</p><p className="text-muted-foreground text-sm">{pv.method}</p></div>
                </div>
                <div className="flex items-center gap-3">
                  <Badge variant="outline">{pv.tunnel}</Badge>
                  <Badge variant="secondary">{pv.latency}</Badge>
                  <Badge variant={pv.status === "active" ? "default" : "secondary"}>{pv.status}</Badge>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
