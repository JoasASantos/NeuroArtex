"use client";

import * as React from "react";

import {
  ArrowRightIcon,
  CheckCircleIcon,
  CircleDotIcon,
  CircleIcon,
  ClockIcon,
  PlayIcon,
  RefreshCwIcon,
  TargetIcon,
  XCircleIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

type PhaseStatus = "completed" | "running" | "pending" | "failed";

interface Task {
  id: string;
  description: string;
  workerType: string;
  tool: string;
  status: PhaseStatus;
  result?: string;
}

interface Finding {
  id: string;
  title: string;
  severity: string;
}

interface KillChainPhase {
  name: string;
  status: PhaseStatus;
  tasks: Task[];
  findings: Finding[];
  gatesPassed: number;
  gatesFailed: number;
}

const TEMPLATES = [
  "Full Kill Chain",
  "Web Application",
  "Infrastructure",
  "Mobile Application",
  "API Security",
  "Active Directory",
];

const MOCK_PLAN: KillChainPhase[] = [
  {
    name: "Reconnaissance",
    status: "completed",
    tasks: [
      { id: "T-001", description: "DNS enumeration", workerType: "recon", tool: "nmap", status: "completed", result: "12 subdomains found" },
      { id: "T-002", description: "Port scanning", workerType: "recon", tool: "nmap", status: "completed", result: "24 open ports" },
      { id: "T-003", description: "Web fingerprinting", workerType: "recon", tool: "playwright", status: "completed", result: "Nginx 1.24, PHP 8.2" },
      { id: "T-004", description: "Directory bruteforce", workerType: "recon", tool: "ffuf", status: "completed", result: "38 paths found" },
    ],
    findings: [
      { id: "F-001", title: "Directory listing enabled on /uploads/", severity: "medium" },
    ],
    gatesPassed: 3,
    gatesFailed: 0,
  },
  {
    name: "Weaponization",
    status: "completed",
    tasks: [
      { id: "T-005", description: "Payload generation for PHP RCE", workerType: "exploit", tool: "custom", status: "completed", result: "Payload ready" },
      { id: "T-006", description: "Reverse shell binary compile", workerType: "exploit", tool: "msfvenom", status: "completed", result: "ELF x64 binary" },
    ],
    findings: [],
    gatesPassed: 1,
    gatesFailed: 0,
  },
  {
    name: "Delivery",
    status: "completed",
    tasks: [
      { id: "T-007", description: "Upload PHP shell via /uploads/", workerType: "exploit", tool: "playwright", status: "completed", result: "Shell uploaded" },
    ],
    findings: [
      { id: "F-002", title: "Unrestricted file upload", severity: "critical" },
    ],
    gatesPassed: 2,
    gatesFailed: 0,
  },
  {
    name: "Exploitation",
    status: "running",
    tasks: [
      { id: "T-008", description: "Execute PHP webshell", workerType: "exploit", tool: "playwright", status: "completed", result: "RCE as www-data" },
      { id: "T-009", description: "Privilege escalation enumeration", workerType: "exploit", tool: "linpeas", status: "running" },
      { id: "T-010", description: "Kernel exploit check", workerType: "exploit", tool: "radare2", status: "pending" },
    ],
    findings: [
      { id: "F-003", title: "Remote Code Execution via webshell", severity: "critical" },
    ],
    gatesPassed: 1,
    gatesFailed: 1,
  },
  {
    name: "Installation",
    status: "pending",
    tasks: [
      { id: "T-011", description: "Deploy persistent backdoor", workerType: "post_exploit", tool: "custom", status: "pending" },
    ],
    findings: [],
    gatesPassed: 0,
    gatesFailed: 0,
  },
  {
    name: "C2",
    status: "pending",
    tasks: [
      { id: "T-012", description: "Establish C2 channel", workerType: "c2", tool: "sliver", status: "pending" },
    ],
    findings: [],
    gatesPassed: 0,
    gatesFailed: 0,
  },
  {
    name: "Actions",
    status: "pending",
    tasks: [
      { id: "T-013", description: "Data exfiltration test", workerType: "post_exploit", tool: "custom", status: "pending" },
      { id: "T-014", description: "Lateral movement", workerType: "pivot", tool: "custom", status: "pending" },
    ],
    findings: [],
    gatesPassed: 0,
    gatesFailed: 0,
  },
  {
    name: "Cleanup",
    status: "pending",
    tasks: [
      { id: "T-015", description: "Remove artifacts", workerType: "post_exploit", tool: "custom", status: "pending" },
      { id: "T-016", description: "Clear logs", workerType: "post_exploit", tool: "custom", status: "pending" },
    ],
    findings: [],
    gatesPassed: 0,
    gatesFailed: 0,
  },
];

const phaseStatusConfig: Record<PhaseStatus, { color: string; bg: string; icon: React.ElementType }> = {
  completed: { color: "text-green-500", bg: "bg-green-500", icon: CheckCircleIcon },
  running: { color: "text-blue-500", bg: "bg-blue-500", icon: CircleDotIcon },
  pending: { color: "text-muted-foreground", bg: "bg-muted", icon: CircleIcon },
  failed: { color: "text-red-500", bg: "bg-red-500", icon: XCircleIcon },
};

const severityColor: Record<string, string> = {
  critical: "bg-red-500/10 text-red-600 dark:text-red-400",
  high: "bg-orange-500/10 text-orange-600 dark:text-orange-400",
  medium: "bg-yellow-500/10 text-yellow-600 dark:text-yellow-400",
  low: "bg-blue-500/10 text-blue-600 dark:text-blue-400",
};

export default function KillChainPlannerPage() {
  const [template, setTemplate] = React.useState("Full Kill Chain");
  const [strategy, setStrategy] = React.useState("Balanced");
  const [target, setTarget] = React.useState("10.0.1.50");
  const [selectedPhase, setSelectedPhase] = React.useState(3);
  const [planActive, setPlanActive] = React.useState(true);

  const phase = MOCK_PLAN[selectedPhase];
  const totalTasks = MOCK_PLAN.reduce((acc, p) => acc + p.tasks.length, 0);
  const completedTasks = MOCK_PLAN.reduce(
    (acc, p) => acc + p.tasks.filter((tk) => tk.status === "completed").length,
    0,
  );
  const totalFindings = MOCK_PLAN.reduce((acc, p) => acc + p.findings.length, 0);
  const totalGatesPassed = MOCK_PLAN.reduce((acc, p) => acc + p.gatesPassed, 0);
  const totalGatesFailed = MOCK_PLAN.reduce((acc, p) => acc + p.gatesFailed, 0);

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Cyber Kill Chain Planner")}</h1>
          <p className="text-muted-foreground">
            {t("Plan and execute full kill chain engagements autonomously")}
          </p>
        </div>
      </div>

      {/* Config Bar */}
      {!planActive && (
        <Card>
          <CardContent className="flex items-center gap-4 p-4">
            <select
              value={template}
              onChange={(e) => setTemplate(e.target.value)}
              className="rounded-md border bg-background px-3 py-2 text-sm"
            >
              {TEMPLATES.map((tmpl) => (
                <option key={tmpl} value={tmpl}>{tmpl}</option>
              ))}
            </select>
            <Input
              placeholder={t("Target (IP, domain, or scope)")}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="max-w-xs"
            />
            <select
              value={strategy}
              onChange={(e) => setStrategy(e.target.value)}
              className="rounded-md border bg-background px-3 py-2 text-sm"
            >
              <option value="Aggressive">Aggressive</option>
              <option value="Stealth">Stealth</option>
              <option value="Balanced">Balanced</option>
            </select>
            <Button onClick={() => setPlanActive(true)}>
              <PlayIcon className="mr-1 h-4 w-4" /> {t("Create Plan")}
            </Button>
          </CardContent>
        </Card>
      )}

      {planActive && (
        <>
          {/* Plan info bar */}
          <div className="flex items-center gap-4 text-sm">
            <Badge variant="outline" className="gap-1">
              <TargetIcon className="h-3 w-3" /> {target}
            </Badge>
            <Badge variant="outline">{template}</Badge>
            <Badge variant="outline">{strategy}</Badge>
            <div className="flex-1" />
            <Button variant="outline" size="sm" onClick={() => setPlanActive(false)}>
              <RefreshCwIcon className="mr-1 h-3 w-3" /> {t("Replan")}
            </Button>
            <Button size="sm">
              <PlayIcon className="mr-1 h-3 w-3" /> {t("Advance Phase")}
            </Button>
          </div>

          {/* Phase Pipeline */}
          <Card>
            <CardContent className="overflow-x-auto p-4">
              <div className="flex items-center gap-1">
                {MOCK_PLAN.map((p, i) => {
                  const cfg = phaseStatusConfig[p.status];
                  const PhaseIcon = cfg.icon;
                  const isSelected = i === selectedPhase;
                  return (
                    <React.Fragment key={p.name}>
                      <button
                        type="button"
                        onClick={() => setSelectedPhase(i)}
                        className={`flex shrink-0 flex-col items-center gap-1 rounded-lg border-2 px-3 py-2 transition-all ${
                          isSelected
                            ? "border-primary bg-primary/5"
                            : "border-transparent hover:bg-accent/50"
                        }`}
                      >
                        <PhaseIcon className={`h-6 w-6 ${cfg.color}`} />
                        <span className="whitespace-nowrap text-xs font-medium">{p.name}</span>
                        <Badge
                          variant="outline"
                          className={`text-[10px] ${cfg.color}`}
                        >
                          {p.status}
                        </Badge>
                      </button>
                      {i < MOCK_PLAN.length - 1 && (
                        <ArrowRightIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                      )}
                    </React.Fragment>
                  );
                })}
              </div>
            </CardContent>
          </Card>

          {/* Phase Detail + Stats */}
          <div className="grid gap-6 lg:grid-cols-4">
            {/* Detail Panel */}
            <div className="space-y-4 lg:col-span-3">
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">
                    {t("Phase")}: {phase.name}
                  </CardTitle>
                  <CardDescription>
                    {phase.tasks.length} {t("tasks")}, {phase.findings.length} {t("findings")}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b text-left text-muted-foreground text-xs">
                        <th className="pb-2">{t("ID")}</th>
                        <th className="pb-2">{t("Description")}</th>
                        <th className="pb-2">{t("Worker")}</th>
                        <th className="pb-2">{t("Tool")}</th>
                        <th className="pb-2">{t("Status")}</th>
                        <th className="pb-2">{t("Result")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {phase.tasks.map((task) => {
                        const tCfg = phaseStatusConfig[task.status];
                        return (
                          <tr key={task.id} className="border-b last:border-0">
                            <td className="py-2 font-mono text-xs">{task.id}</td>
                            <td className="py-2">{task.description}</td>
                            <td className="py-2">
                              <Badge variant="outline" className="text-xs">{task.workerType}</Badge>
                            </td>
                            <td className="py-2">
                              <Badge variant="outline" className="text-xs">{task.tool}</Badge>
                            </td>
                            <td className="py-2">
                              <Badge className={`${tCfg.color} text-xs`}>{task.status}</Badge>
                            </td>
                            <td className="py-2 text-muted-foreground text-xs">{task.result || "—"}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </CardContent>
              </Card>

              {/* Phase Findings */}
              {phase.findings.length > 0 && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">{t("Findings")}</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    {phase.findings.map((f) => (
                      <div key={f.id} className="flex items-center gap-3 rounded border p-2">
                        <span className="font-mono text-muted-foreground text-xs">{f.id}</span>
                        <span className="flex-1 text-sm">{f.title}</span>
                        <Badge className={severityColor[f.severity]}>{f.severity}</Badge>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}

              {/* Phase Gate Results */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t("Gate Results")}</CardTitle>
                </CardHeader>
                <CardContent className="flex items-center gap-6">
                  <div className="flex items-center gap-2">
                    <CheckCircleIcon className="h-5 w-5 text-green-500" />
                    <span className="text-sm">{phase.gatesPassed} {t("passed")}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <XCircleIcon className="h-5 w-5 text-red-500" />
                    <span className="text-sm">{phase.gatesFailed} {t("failed")}</span>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Stats Sidebar */}
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t("Plan Stats")}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground text-sm">{t("Total Tasks")}</span>
                    <span className="font-bold">{totalTasks}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground text-sm">{t("Completed")}</span>
                    <span className="font-bold text-green-500">{completedTasks}</span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-muted">
                    <div
                      className="h-2 rounded-full bg-green-500"
                      style={{ width: `${(completedTasks / totalTasks) * 100}%` }}
                    />
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground text-sm">{t("Findings")}</span>
                    <span className="font-bold">{totalFindings}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground text-sm">{t("Gates Passed")}</span>
                    <span className="font-bold text-green-500">{totalGatesPassed}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground text-sm">{t("Gates Failed")}</span>
                    <span className="font-bold text-red-500">{totalGatesFailed}</span>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-base">{t("Timeline")}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2">
                  <div className="flex items-center gap-2 text-xs">
                    <ClockIcon className="h-3 w-3 text-muted-foreground" />
                    <span className="text-muted-foreground">{t("Started")}: 14:32</span>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <ClockIcon className="h-3 w-3 text-muted-foreground" />
                    <span className="text-muted-foreground">{t("Elapsed")}: 18m 42s</span>
                  </div>
                  <div className="flex items-center gap-2 text-xs">
                    <ClockIcon className="h-3 w-3 text-muted-foreground" />
                    <span className="text-muted-foreground">{t("Est. remaining")}: ~25m</span>
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
