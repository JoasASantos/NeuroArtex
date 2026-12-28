"use client";

import * as React from "react";

import { DownloadIcon, FileSearchIcon, RefreshCwIcon, ShieldCheckIcon, SmartphoneIcon, UploadIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";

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
  const [scans, _setScans] = React.useState<MobSFScan[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [mobsfStatus, _setMobsfStatus] = React.useState<"connected" | "disconnected">("disconnected");

  React.useEffect(() => {
    setLoading(false);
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
          <h1 className="font-bold text-2xl tracking-tight">{t("MobSF — Mobile Security Framework")}</h1>
          <p className="text-muted-foreground">{t("Static and dynamic analysis for Android and iOS applications")}</p>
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
            <CardTitle className="font-medium text-sm">{t("Total Scans")}</CardTitle>
            <FileSearchIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{scans.length}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Avg Risk Score")}</CardTitle>
            <ShieldCheckIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{avgRisk}/100</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Total Findings")}</CardTitle>
            <SmartphoneIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{totalFindings}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Active Scans")}</CardTitle>
            <RefreshCwIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{scans.filter((s) => s.status === "scanning").length}</div>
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
              <h3 className="font-semibold text-lg">{t("No scans yet")}</h3>
              <p className="mb-4 max-w-sm text-muted-foreground text-sm">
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
                      <p className="text-muted-foreground text-sm">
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
                        scan.status === "completed" ? "default" : scan.status === "failed" ? "destructive" : "outline"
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
