"use client";

import * as React from "react";

import {
  DownloadIcon,
  FileSearchIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  UploadIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

interface MobSFScan {
  id: string;
  filename: string;
  platform: "android" | "ios";
  scanType: "static" | "dynamic";
  status: "queued" | "scanning" | "completed" | "failed";
  progress: number;
  riskScore?: number;
  findings?: number;
  startedAt: string;
  completedAt?: string;
}

export default function MobSFPage() {
  const [scans, setScans] = React.useState<MobSFScan[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [mobsfStatus, setMobsfStatus] = React.useState<"connected" | "disconnected">("disconnected");

  React.useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const [scanRes, statusRes] = await Promise.all([
          api.get("/api/mobile/mobsf/scans"),
          api.get("/api/mobile/mobsf/status"),
        ]);
        if (!cancelled) {
          if (scanRes.ok) setScans(await scanRes.json());
          if (statusRes.ok) {
            const s = await statusRes.json();
            setMobsfStatus(s.connected ? "connected" : "disconnected");
          }
        }
      } catch {
        // API may not exist yet
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    const cleanup = setVisibleInterval(load, 8_000);
    return () => {
      cancelled = true;
      cleanup();
    };
  }, []);

  const completedScans = scans.filter((s) => s.status === "completed");
  const avgRisk =
    completedScans.length > 0
      ? Math.round(completedScans.reduce((sum, s) => sum + (s.riskScore || 0), 0) / completedScans.length)
      : 0;
  const totalFindings = completedScans.reduce((sum, s) => sum + (s.findings || 0), 0);

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t("MobSF — Mobile Security Framework")}</h1>
          <p className="text-muted-foreground">
            {t("Static and dynamic analysis for Android and iOS applications")}
          </p>
        </div>
        <div className="flex gap-2">
          <Badge variant={mobsfStatus === "connected" ? "default" : "destructive"}>
            {mobsfStatus === "connected" ? t("Connected") : t("Disconnected")}
          </Badge>
          <Button>
            <UploadIcon className="mr-2 h-4 w-4" />
            {t("Upload APK / IPA")}
          </Button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("Total Scans")}</CardTitle>
            <FileSearchIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{scans.length}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("Avg Risk Score")}</CardTitle>
            <ShieldCheckIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{avgRisk}/100</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("Total Findings")}</CardTitle>
            <SmartphoneIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{totalFindings}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("Active Scans")}</CardTitle>
            <RefreshCwIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{scans.filter((s) => s.status === "scanning").length}</div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Scan History")}</CardTitle>
          <CardDescription>{t("All mobile application security scans")}</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <RefreshCwIcon className="mr-2 h-4 w-4 animate-spin" />
              {t("Loading...")}
            </div>
          ) : scans.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <SmartphoneIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
              <h3 className="text-lg font-semibold">{t("No scans yet")}</h3>
              <p className="mb-4 max-w-sm text-sm text-muted-foreground">
                {t("Upload an APK or IPA file to start your first mobile security scan with MobSF.")}
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {scans.map((scan) => (
                <div
                  key={scan.id}
                  className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50"
                >
                  <div className="flex items-center gap-4">
                    <SmartphoneIcon className="h-5 w-5 text-muted-foreground" />
                    <div>
                      <p className="font-medium">{scan.filename}</p>
                      <p className="text-sm text-muted-foreground">
                        {scan.platform.toUpperCase()} · {scan.scanType} · {scan.startedAt}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    {scan.status === "scanning" && (
                      <div className="w-24">
                        <Progress value={scan.progress} />
                      </div>
                    )}
                    {scan.riskScore !== undefined && (
                      <Badge variant={scan.riskScore > 70 ? "destructive" : "secondary"}>
                        {t("Risk")}: {scan.riskScore}
                      </Badge>
                    )}
                    <Badge
                      variant={
                        scan.status === "completed"
                          ? "default"
                          : scan.status === "failed"
                            ? "destructive"
                            : "outline"
                      }
                    >
                      {scan.status}
                    </Badge>
                    {scan.status === "completed" && (
                      <Button variant="ghost" size="icon">
                        <DownloadIcon className="h-4 w-4" />
                      </Button>
                    )}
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
