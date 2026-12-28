"use client";
import * as React from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { ZapIcon, PlayIcon, PauseIcon, BarChartIcon } from "lucide-react";

interface FuzzJob { id: string; target: string; endpoint: string; method: string; mutations: number; findings: number; status: string; duration: string; }
const mockJobs: FuzzJob[] = [
  { id: "1", target: "api.example.com", endpoint: "/api/v1/users", method: "POST", mutations: 12450, findings: 3, status: "running", duration: "14m" },
  { id: "2", target: "api.example.com", endpoint: "/api/v1/auth/login", method: "POST", mutations: 8200, findings: 1, status: "completed", duration: "8m" },
  { id: "3", target: "app.example.com", endpoint: "/graphql", method: "POST", mutations: 24000, findings: 7, status: "completed", duration: "32m" },
  { id: "4", target: "api.example.com", endpoint: "/api/v1/files/upload", method: "PUT", mutations: 3100, findings: 0, status: "running", duration: "4m" },
];
const statusColors: Record<string,string> = { running: "bg-green-500/10 text-green-400", completed: "bg-blue-500/10 text-blue-400", paused: "bg-yellow-500/10 text-yellow-400", failed: "bg-red-500/10 text-red-400" };

export default function FuzzerPage() {
  const [search, setSearch] = React.useState("");
  const filtered = mockJobs.filter((j) => !search || j.endpoint.includes(search) || j.target.includes(search));
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div><h1 className="text-2xl font-bold">{t("Smart API Fuzzer")}</h1><p className="text-sm text-muted-foreground">{t("Schema-aware fuzzing with boundary values, type confusion, and mass assignment detection")}</p></div>
        <Button><ZapIcon className="mr-2 h-4 w-4" />{t("New Fuzz Job")}</Button>
      </div>
      <div className="grid grid-cols-4 gap-4">
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockJobs.length}</p><p className="text-xs text-muted-foreground">{t("Fuzz Jobs")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockJobs.reduce((s,j)=>s+j.mutations,0).toLocaleString()}</p><p className="text-xs text-muted-foreground">{t("Total Mutations")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockJobs.reduce((s,j)=>s+j.findings,0)}</p><p className="text-xs text-muted-foreground">{t("Findings")}</p></CardContent></Card>
        <Card><CardContent className="pt-6"><p className="text-2xl font-bold">{mockJobs.filter(j=>j.status==="running").length}</p><p className="text-xs text-muted-foreground">{t("Running")}</p></CardContent></Card>
      </div>
      <Input placeholder={t("Search jobs...")} value={search} onChange={(e) => setSearch(e.target.value)} className="max-w-sm" />
      <div className="grid gap-3">{filtered.map((job)=>(
        <Card key={job.id}><CardContent className="py-3"><div className="flex items-center justify-between"><div className="flex items-center gap-4"><ZapIcon className="h-5 w-5 text-muted-foreground" /><div><p className="font-medium">{job.method} <span className="font-mono text-muted-foreground">{job.target}{job.endpoint}</span></p><div className="flex items-center gap-2 mt-1"><Badge className={statusColors[job.status]||""}>{job.status}</Badge><Badge variant="outline">{job.mutations.toLocaleString()} mutations</Badge>{job.findings>0&&<Badge className="bg-red-500/10 text-red-400">{job.findings} findings</Badge>}</div></div></div><div className="flex items-center gap-4"><div className="text-right"><p className="text-xs text-muted-foreground">{t("Duration")}</p><p className="text-sm font-mono">{job.duration}</p></div>{job.status==="running"?<Button size="sm" variant="outline"><PauseIcon className="h-4 w-4" /></Button>:<Button size="sm" variant="outline"><BarChartIcon className="h-4 w-4" /></Button>}</div></div></CardContent></Card>
      ))}</div>
    </div>
  );
}
