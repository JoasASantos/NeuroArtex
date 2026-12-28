"use client";

import * as React from "react";

import { ActivityIcon, CheckCircleIcon, ClockIcon, RefreshCwIcon, XCircleIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

interface Job {
  id: string;
  workerType: string;
  description: string;
  status: "queued" | "running" | "completed" | "failed";
  createdAt: string;
  startedAt?: string;
  completedAt?: string;
  workerId?: string;
}

export default function WorkerQueuePage() {
  const [jobs, setJobs] = React.useState<Job[]>([]);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const res = await api.get("/api/workers/queue");
        if (!cancelled && res.ok) setJobs(await res.json());
      } catch {} finally { if (!cancelled) setLoading(false); }
    }
    load();
    const cleanup = setVisibleInterval(load, 5_000);
    return () => { cancelled = true; cleanup(); };
  }, []);

  const statusIcon: Record<string, React.ReactNode> = {
    queued: <ClockIcon className="h-4 w-4 text-muted-foreground" />,
    running: <RefreshCwIcon className="h-4 w-4 animate-spin text-primary" />,
    completed: <CheckCircleIcon className="h-4 w-4 text-green-600" />,
    failed: <XCircleIcon className="h-4 w-4 text-red-600" />,
  };

  return (
    <div className="flex flex-col gap-6 p-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">{t("Job Queue")}</h1>
        <p className="text-muted-foreground">{t("View and manage worker job queue")}</p>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        {(["queued", "running", "completed", "failed"] as const).map((s) => (
          <Card key={s}>
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-sm font-medium capitalize">{t(s)}</CardTitle>
              {statusIcon[s]}
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{jobs.filter((j) => j.status === s).length}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Jobs")}</CardTitle>
          <CardDescription>{t("All queued and recently completed jobs")}</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <RefreshCwIcon className="mr-2 h-4 w-4 animate-spin" /> {t("Loading...")}
            </div>
          ) : jobs.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 text-center">
              <ActivityIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
              <h3 className="text-lg font-semibold">{t("Queue is empty")}</h3>
              <p className="text-sm text-muted-foreground">{t("Jobs dispatched to workers will appear here.")}</p>
            </div>
          ) : (
            <div className="space-y-3">
              {jobs.map((job) => (
                <div key={job.id} className="flex items-center justify-between rounded-lg border p-3 transition-colors hover:bg-accent/50">
                  <div className="flex items-center gap-3">
                    {statusIcon[job.status]}
                    <div>
                      <p className="text-sm font-medium">{job.description}</p>
                      <p className="text-xs text-muted-foreground">{job.workerType} · {job.createdAt}</p>
                    </div>
                  </div>
                  <Badge variant={job.status === "completed" ? "default" : job.status === "failed" ? "destructive" : "outline"}>
                    {job.status}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
