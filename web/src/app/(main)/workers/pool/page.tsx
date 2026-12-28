"use client";

import * as React from "react";

import {
  BrainIcon,
  CpuIcon,
  PauseIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
  SettingsIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

interface Worker {
  id: string;
  name: string;
  type: "recon" | "exploit" | "c2" | "mobile" | "report" | "code-audit" | "cloud" | "custom";
  model: string;
  status: "idle" | "running" | "paused" | "error";
  currentJob?: string;
  completedJobs: number;
  cpuUsage: number;
  memoryMB: number;
  uptime: string;
}

const WORKER_TYPE_COLORS: Record<string, string> = {
  recon: "bg-blue-500/10 text-blue-600 dark:text-blue-400",
  exploit: "bg-red-500/10 text-red-600 dark:text-red-400",
  c2: "bg-purple-500/10 text-purple-600 dark:text-purple-400",
  mobile: "bg-green-500/10 text-green-600 dark:text-green-400",
  report: "bg-amber-500/10 text-amber-600 dark:text-amber-400",
  "code-audit": "bg-cyan-500/10 text-cyan-600 dark:text-cyan-400",
  cloud: "bg-indigo-500/10 text-indigo-600 dark:text-indigo-400",
  custom: "bg-gray-500/10 text-gray-600 dark:text-gray-400",
};

export default function WorkerPoolPage() {
  const [workers, setWorkers] = React.useState<Worker[]>([]);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const res = await api.get("/api/workers/pool");
        if (!cancelled && res.ok) setWorkers(await res.json());
      } catch {
        // API not ready
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    const cleanup = setVisibleInterval(load, 5_000);
    return () => {
      cancelled = true;
      cleanup();
    };
  }, []);

  const running = workers.filter((w) => w.status === "running").length;
  const totalJobs = workers.reduce((s, w) => s + w.completedJobs, 0);

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t("Worker Pool")}</h1>
          <p className="text-muted-foreground">
            {t("Manage autonomous workers with dedicated AI models per task type")}
          </p>
        </div>
        <Button>
          <PlusIcon className="mr-2 h-4 w-4" />
          {t("Spawn Worker")}
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("Total Workers")}</CardTitle>
            <ServerIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{workers.length}</div>
            <p className="text-xs text-muted-foreground">{running} {t("running")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("Jobs Completed")}</CardTitle>
            <CpuIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{totalJobs}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("Worker Types")}</CardTitle>
            <BrainIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{new Set(workers.map((w) => w.type)).size}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">{t("AI Models")}</CardTitle>
            <SettingsIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{new Set(workers.map((w) => w.model)).size}</div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Active Workers")}</CardTitle>
          <CardDescription>
            {t("Each worker runs with a dedicated AI model optimized for its task type")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <RefreshCwIcon className="mr-2 h-4 w-4 animate-spin" />
              {t("Loading...")}
            </div>
          ) : workers.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <ServerIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
              <h3 className="text-lg font-semibold">{t("No workers running")}</h3>
              <p className="mb-4 max-w-sm text-sm text-muted-foreground">
                {t("Spawn workers to distribute tasks across dedicated AI-powered agents. Each worker type uses an optimized model.")}
              </p>
              <div className="flex flex-wrap justify-center gap-2">
                {Object.keys(WORKER_TYPE_COLORS).map((type) => (
                  <Badge key={type} variant="outline" className={WORKER_TYPE_COLORS[type]}>
                    {type}
                  </Badge>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {workers.map((worker) => (
                <div
                  key={worker.id}
                  className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50"
                >
                  <div className="flex items-center gap-4">
                    <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10">
                      <ServerIcon className="h-5 w-5 text-primary" />
                    </div>
                    <div>
                      <p className="font-medium">{worker.name}</p>
                      <p className="text-sm text-muted-foreground">
                        {worker.model} · {worker.completedJobs} {t("jobs")} · {worker.uptime}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <Badge className={WORKER_TYPE_COLORS[worker.type]}>{worker.type}</Badge>
                    {worker.status === "running" && worker.currentJob && (
                      <span className="max-w-[200px] truncate text-xs text-muted-foreground">
                        {worker.currentJob}
                      </span>
                    )}
                    <div className="w-20">
                      <Progress value={worker.cpuUsage} />
                    </div>
                    <Badge
                      variant={
                        worker.status === "running"
                          ? "default"
                          : worker.status === "error"
                            ? "destructive"
                            : "outline"
                      }
                    >
                      {worker.status}
                    </Badge>
                    <Button variant="ghost" size="icon">
                      {worker.status === "running" ? (
                        <PauseIcon className="h-4 w-4" />
                      ) : (
                        <PlayIcon className="h-4 w-4" />
                      )}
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
