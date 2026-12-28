"use client";

import * as React from "react";

import { CrosshairIcon, PlusIcon, PowerIcon, RefreshCwIcon, ServerIcon, ShieldIcon, ZapIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

interface C2Framework {
  id: string;
  name: string;
  type: string;
  status: "connected" | "disconnected" | "error";
  listeners: number;
  beacons: number;
  host: string;
  port: number;
  lastSeen?: string;
}

const C2_TYPES = [
  { value: "cobaltstrike", label: "Cobalt Strike" },
  { value: "sliver", label: "Sliver" },
  { value: "adaptix", label: "Adaptix C2" },
  { value: "havoc", label: "Havoc" },
  { value: "mythic", label: "Mythic" },
  { value: "bruteratel", label: "Brute Ratel C4" },
  { value: "metasploit", label: "Metasploit" },
  { value: "empire", label: "Empire" },
];

function StatusDot({ status }: { status: string }) {
  const color = status === "connected" ? "bg-green-500" : status === "error" ? "bg-red-500" : "bg-gray-400";
  return <span className={`inline-block h-2.5 w-2.5 rounded-full ${color}`} />;
}

export default function C2HubPage() {
  const [frameworks, _setFrameworks] = React.useState<C2Framework[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [connectOpen, setConnectOpen] = React.useState(false);
  const [newC2, setNewC2] = React.useState({ name: "", type: "", host: "", port: "", apiKey: "" });

  React.useEffect(() => {
    setLoading(false);
  }, []);

  const connected = frameworks.filter((f) => f.status === "connected").length;
  const totalBeacons = frameworks.reduce((s, f) => s + f.beacons, 0);
  const totalListeners = frameworks.reduce((s, f) => s + f.listeners, 0);

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("C2 Command & Control Hub")}</h1>
          <p className="text-muted-foreground">
            {t("Manage and orchestrate multiple C2 frameworks from a unified interface")}
          </p>
        </div>
        <Dialog open={connectOpen} onOpenChange={setConnectOpen}>
          <DialogTrigger asChild>
            <Button>
              <PlusIcon className="mr-2 h-4 w-4" />
              {t("Connect Framework")}
            </Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>{t("Connect C2 Framework")}</DialogTitle>
            </DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="grid gap-2">
                <Label>{t("Name")}</Label>
                <Input placeholder="My Cobalt Strike" value={newC2.name} onChange={(e) => setNewC2({ ...newC2, name: e.target.value })} />
              </div>
              <div className="grid gap-2">
                <Label>{t("Framework Type")}</Label>
                <Select value={newC2.type} onValueChange={(v) => setNewC2({ ...newC2, type: v })}>
                  <SelectTrigger><SelectValue placeholder={t("Select framework...")} /></SelectTrigger>
                  <SelectContent>
                    {C2_TYPES.map((c2) => (
                      <SelectItem key={c2.value} value={c2.value}>{c2.label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="grid gap-2">
                  <Label>{t("Host")}</Label>
                  <Input placeholder="192.168.1.100" value={newC2.host} onChange={(e) => setNewC2({ ...newC2, host: e.target.value })} />
                </div>
                <div className="grid gap-2">
                  <Label>{t("Port")}</Label>
                  <Input placeholder="50050" type="number" value={newC2.port} onChange={(e) => setNewC2({ ...newC2, port: e.target.value })} />
                </div>
              </div>
              <div className="grid gap-2">
                <Label>{t("API Key / Token")}</Label>
                <Input placeholder="••••••••" type="password" value={newC2.apiKey} onChange={(e) => setNewC2({ ...newC2, apiKey: e.target.value })} />
              </div>
              <Button onClick={() => { console.log("Connect C2:", newC2); setConnectOpen(false); setNewC2({ name: "", type: "", host: "", port: "", apiKey: "" }); }}>
                {t("Connect")}
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>

      {/* Stats row */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Frameworks")}</CardTitle>
            <ServerIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{frameworks.length}</div>
            <p className="text-muted-foreground text-xs">
              {connected} {t("connected")}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Active Beacons")}</CardTitle>
            <ZapIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{totalBeacons}</div>
            <p className="text-muted-foreground text-xs">{t("across all frameworks")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Listeners")}</CardTitle>
            <CrosshairIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{totalListeners}</div>
            <p className="text-muted-foreground text-xs">{t("active listeners")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Supported")}</CardTitle>
            <ShieldIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{C2_TYPES.length}</div>
            <p className="text-muted-foreground text-xs">{t("C2 framework types")}</p>
          </CardContent>
        </Card>
      </div>

      {/* Frameworks list */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Connected Frameworks")}</CardTitle>
          <CardDescription>{t("All registered C2 framework connections")}</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <RefreshCwIcon className="mr-2 h-4 w-4 animate-spin" />
              {t("Loading...")}
            </div>
          ) : frameworks.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <CrosshairIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
              <h3 className="font-semibold text-lg">{t("No C2 frameworks connected")}</h3>
              <p className="mb-4 max-w-sm text-muted-foreground text-sm">
                {t(
                  "Connect your first C2 framework to start managing beacons, listeners, and sessions from NeuroArtex.",
                )}
              </p>
              <div className="flex flex-wrap justify-center gap-2">
                {C2_TYPES.map((c2) => (
                  <Badge key={c2.value} variant="outline">
                    {c2.label}
                  </Badge>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {frameworks.map((fw) => (
                <div
                  key={fw.id}
                  className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50"
                >
                  <div className="flex items-center gap-4">
                    <StatusDot status={fw.status} />
                    <div>
                      <p className="font-medium">{fw.name}</p>
                      <p className="text-muted-foreground text-sm">
                        {fw.type} — {fw.host}:{fw.port}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <Badge variant="secondary">
                      {fw.beacons} {t("beacons")}
                    </Badge>
                    <Badge variant="outline">
                      {fw.listeners} {t("listeners")}
                    </Badge>
                    <Button variant="ghost" size="icon">
                      <PowerIcon className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
