"use client";

import * as React from "react";

import {
  HardDriveIcon,
  MonitorIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SmartphoneIcon,
  SquareIcon,
  TabletIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

interface Emulator {
  id: string;
  name: string;
  platform: "android" | "ios";
  provider: "vphone" | "apksim" | "rea" | "local-avd" | "corellium";
  status: "stopped" | "booting" | "running" | "error";
  osVersion: string;
  deviceModel: string;
  ip?: string;
}

const PROVIDERS = [
  { value: "vphone", label: "vPhone", desc: "Cloud Android/iOS emulation" },
  { value: "apksim", label: "APKSim", desc: "APK simulation and analysis" },
  { value: "rea", label: "REA", desc: "Remote Emulated Android" },
  { value: "local-avd", label: "Local AVD", desc: "Android Virtual Device (local)" },
  { value: "corellium", label: "Corellium", desc: "Virtual iOS/Android devices" },
];

export default function EmulatorsPage() {
  const [emulators, _setEmulators] = React.useState<Emulator[]>([]);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    setLoading(false);
  }, []);

  const running = emulators.filter((e) => e.status === "running").length;

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Device Emulators")}</h1>
          <p className="text-muted-foreground">
            {t("Manage Android and iOS emulators for mobile penetration testing")}
          </p>
        </div>
        <Button>
          <PlusIcon className="mr-2 h-4 w-4" />
          {t("Launch Emulator")}
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Total Devices")}</CardTitle>
            <HardDriveIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{emulators.length}</div>
            <p className="text-muted-foreground text-xs">
              {running} {t("running")}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Android")}</CardTitle>
            <SmartphoneIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{emulators.filter((e) => e.platform === "android").length}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("iOS")}</CardTitle>
            <TabletIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{emulators.filter((e) => e.platform === "ios").length}</div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Emulator Providers")}</CardTitle>
          <CardDescription>{t("Supported emulation backends")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-3 md:grid-cols-3">
            {PROVIDERS.map((p) => (
              <div key={p.value} className="rounded-lg border p-4">
                <div className="flex items-center gap-2">
                  <MonitorIcon className="h-5 w-5 text-primary" />
                  <span className="font-medium">{p.label}</span>
                </div>
                <p className="mt-1 text-muted-foreground text-sm">{p.desc}</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Active Devices")}</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <RefreshCwIcon className="mr-2 h-4 w-4 animate-spin" />
              {t("Loading...")}
            </div>
          ) : emulators.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <SmartphoneIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
              <h3 className="font-semibold text-lg">{t("No emulators running")}</h3>
              <p className="mb-4 max-w-sm text-muted-foreground text-sm">
                {t("Launch an emulator using vPhone, APKSim, REA, or your local AVDs to begin mobile testing.")}
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {emulators.map((emu) => (
                <div
                  key={emu.id}
                  className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50"
                >
                  <div className="flex items-center gap-4">
                    {emu.platform === "android" ? (
                      <SmartphoneIcon className="h-5 w-5 text-green-600" />
                    ) : (
                      <TabletIcon className="h-5 w-5 text-blue-600" />
                    )}
                    <div>
                      <p className="font-medium">{emu.name}</p>
                      <p className="text-muted-foreground text-sm">
                        {emu.deviceModel} · {emu.osVersion} · {emu.provider}
                        {emu.ip && ` · ${emu.ip}`}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <Badge
                      variant={
                        emu.status === "running" ? "default" : emu.status === "error" ? "destructive" : "outline"
                      }
                    >
                      {emu.status}
                    </Badge>
                    <Button variant="ghost" size="icon">
                      {emu.status === "running" ? <SquareIcon className="h-4 w-4" /> : <PlayIcon className="h-4 w-4" />}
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
