"use client";

import * as React from "react";

import { RefreshCwIcon, ZapIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

interface C2Session {
  id: string;
  framework: string;
  hostname: string;
  username: string;
  ip: string;
  os: string;
  arch: string;
  pid: number;
  lastCheckin: string;
  sleep: string;
  integrity: "low" | "medium" | "high" | "system";
}

export default function C2SessionsPage() {
  const [sessions, setSessions] = React.useState<C2Session[]>([]);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const res = await api.get("/api/c2/sessions");
        if (!cancelled && res.ok) setSessions(await res.json());
      } catch {} finally { if (!cancelled) setLoading(false); }
    }
    load();
    const cleanup = setVisibleInterval(load, 5_000);
    return () => { cancelled = true; cleanup(); };
  }, []);

  const integrityColor: Record<string, string> = {
    system: "bg-red-500/10 text-red-600",
    high: "bg-orange-500/10 text-orange-600",
    medium: "bg-yellow-500/10 text-yellow-600",
    low: "bg-gray-500/10 text-gray-600",
  };

  return (
    <div className="flex flex-col gap-6 p-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">{t("C2 Sessions")}</h1>
        <p className="text-muted-foreground">{t("Active beacon and agent sessions across all C2 frameworks")}</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Active Sessions")} ({sessions.length})</CardTitle>
          <CardDescription>{t("Real-time view of all C2 sessions")}</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <RefreshCwIcon className="mr-2 h-4 w-4 animate-spin" /> {t("Loading...")}
            </div>
          ) : sessions.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <ZapIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
              <h3 className="text-lg font-semibold">{t("No active sessions")}</h3>
              <p className="text-sm text-muted-foreground">{t("Sessions will appear here when beacons check in.")}</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-muted-foreground">
                    <th className="p-2">{t("Framework")}</th>
                    <th className="p-2">{t("Host")}</th>
                    <th className="p-2">{t("User")}</th>
                    <th className="p-2">{t("IP")}</th>
                    <th className="p-2">{t("OS")}</th>
                    <th className="p-2">{t("PID")}</th>
                    <th className="p-2">{t("Integrity")}</th>
                    <th className="p-2">{t("Sleep")}</th>
                    <th className="p-2">{t("Last Checkin")}</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.id} className="border-b transition-colors hover:bg-accent/50">
                      <td className="p-2"><Badge variant="outline">{s.framework}</Badge></td>
                      <td className="p-2 font-medium">{s.hostname}</td>
                      <td className="p-2">{s.username}</td>
                      <td className="p-2 font-mono text-xs">{s.ip}</td>
                      <td className="p-2">{s.os} {s.arch}</td>
                      <td className="p-2 font-mono">{s.pid}</td>
                      <td className="p-2"><Badge className={integrityColor[s.integrity]}>{s.integrity}</Badge></td>
                      <td className="p-2">{s.sleep}</td>
                      <td className="p-2 text-muted-foreground">{s.lastCheckin}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
