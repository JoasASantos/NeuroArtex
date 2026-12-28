"use client";

import * as React from "react";

import {
  CheckCircleIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ClockIcon,
  EyeIcon,
  FilterIcon,
  ShieldCheckIcon,
  ThumbsDownIcon,
  ThumbsUpIcon,
  XCircleIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

type GateStatus = "passed" | "failed" | "pending" | "needs_review";
type GateType =
  | "false_positive"
  | "exploit_verify"
  | "severity_confirm"
  | "path_discovery"
  | "scope_check"
  | "compliance_check";

interface Vote {
  agent: string;
  verdict: "approve" | "reject";
  confidence: number;
  reason: string;
}

interface Evidence {
  type: "screenshot" | "log" | "packet" | "code";
  content: string;
}

interface Gate {
  id: string;
  type: GateType;
  findingId: string;
  findingTitle: string;
  status: GateStatus;
  votes: Vote[];
  evidence: Evidence[];
  created: string;
}

const MOCK_GATES: Gate[] = [
  {
    id: "GV-001",
    type: "false_positive",
    findingId: "F-042",
    findingTitle: "SQL Injection in /api/users",
    status: "passed",
    votes: [
      { agent: "code_audit_1", verdict: "approve", confidence: 95, reason: "Confirmed parameterized query bypass" },
      { agent: "exploit_1", verdict: "approve", confidence: 88, reason: "Successfully extracted data via UNION" },
      { agent: "verify_1", verdict: "approve", confidence: 92, reason: "Reproduced with sqlmap" },
    ],
    evidence: [
      { type: "log", content: "sqlmap --url 'http://target/api/users?id=1' --dbs => 3 databases found" },
      { type: "code", content: "query = f\"SELECT * FROM users WHERE id = {user_input}\"" },
    ],
    created: "2 min ago",
  },
  {
    id: "GV-002",
    type: "exploit_verify",
    findingId: "F-043",
    findingTitle: "XSS Reflected in search parameter",
    status: "pending",
    votes: [
      { agent: "web_audit_1", verdict: "approve", confidence: 78, reason: "Payload reflected without encoding" },
    ],
    evidence: [
      { type: "screenshot", content: "Alert box triggered with document.cookie" },
    ],
    created: "5 min ago",
  },
  {
    id: "GV-003",
    type: "severity_confirm",
    findingId: "F-038",
    findingTitle: "Open redirect on login page",
    status: "failed",
    votes: [
      { agent: "code_audit_1", verdict: "reject", confidence: 85, reason: "Redirect validated against allowlist" },
      { agent: "web_audit_1", verdict: "reject", confidence: 90, reason: "Could not bypass validation" },
    ],
    evidence: [
      { type: "log", content: "HTTP 403 returned for external redirect attempts" },
    ],
    created: "12 min ago",
  },
  {
    id: "GV-004",
    type: "path_discovery",
    findingId: "F-045",
    findingTitle: "SSRF via PDF generator",
    status: "needs_review",
    votes: [
      { agent: "exploit_1", verdict: "approve", confidence: 72, reason: "Partial SSRF, only internal DNS resolved" },
      { agent: "verify_1", verdict: "reject", confidence: 65, reason: "Could not reach IMDS endpoint" },
    ],
    evidence: [
      { type: "packet", content: "DNS query for 169.254.169.254 observed but TCP blocked" },
    ],
    created: "18 min ago",
  },
  {
    id: "GV-005",
    type: "scope_check",
    findingId: "F-046",
    findingTitle: "Pivot attempt to 10.0.2.0/24",
    status: "passed",
    votes: [
      { agent: "scope_1", verdict: "approve", confidence: 100, reason: "10.0.2.0/24 is in scope per engagement rules" },
    ],
    evidence: [
      { type: "log", content: "Scope definition includes 10.0.0.0/16" },
    ],
    created: "22 min ago",
  },
  {
    id: "GV-006",
    type: "compliance_check",
    findingId: "F-047",
    findingTitle: "Credential spray against AD",
    status: "pending",
    votes: [],
    evidence: [],
    created: "1 min ago",
  },
];

const statusConfig: Record<GateStatus, { color: string; icon: React.ElementType; label: string }> = {
  passed: { color: "bg-green-500/10 text-green-600 dark:text-green-400", icon: CheckCircleIcon, label: "Passed" },
  failed: { color: "bg-red-500/10 text-red-600 dark:text-red-400", icon: XCircleIcon, label: "Failed" },
  pending: { color: "bg-yellow-500/10 text-yellow-600 dark:text-yellow-400", icon: ClockIcon, label: "Pending" },
  needs_review: { color: "bg-blue-500/10 text-blue-600 dark:text-blue-400", icon: EyeIcon, label: "Needs Review" },
};

const typeLabels: Record<GateType, string> = {
  false_positive: "FP Detection",
  exploit_verify: "Exploit Verify",
  severity_confirm: "Severity",
  path_discovery: "Path Discovery",
  scope_check: "Scope Check",
  compliance_check: "Compliance",
};

export default function ValidationGatesPage() {
  const [filter, setFilter] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<GateStatus | "all">("all");
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [gateOpen, setGateOpen] = React.useState(false);
  const [newGate, setNewGate] = React.useState({ findingId: "", type: "false_positive" as GateType, threshold: "75", validators: "3" });

  const filtered = MOCK_GATES.filter((g) => {
    if (statusFilter !== "all" && g.status !== statusFilter) return false;
    if (filter && !g.findingTitle.toLowerCase().includes(filter.toLowerCase()) && !g.id.toLowerCase().includes(filter.toLowerCase())) {
      return false;
    }
    return true;
  });

  const counts = {
    total: MOCK_GATES.length,
    passed: MOCK_GATES.filter((g) => g.status === "passed").length,
    failed: MOCK_GATES.filter((g) => g.status === "failed").length,
    pending: MOCK_GATES.filter((g) => g.status === "pending").length,
    needs_review: MOCK_GATES.filter((g) => g.status === "needs_review").length,
  };

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Validation Gates")}</h1>
          <p className="text-muted-foreground">{t("Review and manage finding validation gates")}</p>
        </div>
        <Dialog open={gateOpen} onOpenChange={setGateOpen}>
          <DialogTrigger asChild>
            <Button><ShieldCheckIcon className="mr-2 h-4 w-4" />{t("New Gate")}</Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{t("New Validation Gate")}</DialogTitle></DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="grid gap-2"><Label>{t("Finding ID")}</Label><Input placeholder="F-001" value={newGate.findingId} onChange={(e) => setNewGate({ ...newGate, findingId: e.target.value })} /></div>
              <div className="grid gap-2"><Label>{t("Gate Type")}</Label>
                <Select value={newGate.type} onValueChange={(v) => setNewGate({ ...newGate, type: v as GateType })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    {(Object.entries(typeLabels) as [GateType, string][]).map(([k, v]) => <SelectItem key={k} value={k}>{v}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="grid gap-2"><Label>{t("Confidence Threshold %")}</Label><Input type="number" value={newGate.threshold} onChange={(e) => setNewGate({ ...newGate, threshold: e.target.value })} /></div>
                <div className="grid gap-2"><Label>{t("Min Validators")}</Label><Input type="number" value={newGate.validators} onChange={(e) => setNewGate({ ...newGate, validators: e.target.value })} /></div>
              </div>
              <Button onClick={() => { console.log("New gate:", newGate); setGateOpen(false); setNewGate({ findingId: "", type: "false_positive", threshold: "75", validators: "3" }); }}>{t("Create Gate")}</Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>

      {/* Summary Cards */}
      <div className="grid gap-3 sm:grid-cols-5">
        <Card className="cursor-pointer transition-colors hover:bg-accent/50" onClick={() => setStatusFilter("all")}>
          <CardContent className="p-4 text-center">
            <div className="font-bold text-2xl">{counts.total}</div>
            <div className="text-muted-foreground text-xs">{t("Total Gates")}</div>
          </CardContent>
        </Card>
        {(["passed", "failed", "pending", "needs_review"] as GateStatus[]).map((s) => {
          const cfg = statusConfig[s];
          const Ico = cfg.icon;
          return (
            <Card
              key={s}
              className={`cursor-pointer transition-colors hover:bg-accent/50 ${statusFilter === s ? "ring-2 ring-primary" : ""}`}
              onClick={() => setStatusFilter(statusFilter === s ? "all" : s)}
            >
              <CardContent className="flex items-center gap-2 p-4">
                <Ico className={`h-5 w-5 ${cfg.color.split(" ").slice(1).join(" ")}`} />
                <div>
                  <div className="font-bold text-xl">{counts[s]}</div>
                  <div className="text-muted-foreground text-xs">{cfg.label}</div>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Filter */}
      <div className="flex gap-2">
        <div className="relative flex-1">
          <FilterIcon className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder={t("Filter by finding or gate ID...")}
            className="pl-10"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>
      </div>

      {/* Gates List */}
      <div className="space-y-2">
        {filtered.map((gate) => {
          const isExpanded = expanded === gate.id;
          const cfg = statusConfig[gate.status];
          const StatusIcon = cfg.icon;
          return (
            <Card key={gate.id}>
              <div
                className="flex cursor-pointer items-center gap-3 p-4 transition-colors hover:bg-accent/50"
                onClick={() => setExpanded(isExpanded ? null : gate.id)}
              >
                {isExpanded ? (
                  <ChevronDownIcon className="h-4 w-4 text-muted-foreground" />
                ) : (
                  <ChevronRightIcon className="h-4 w-4 text-muted-foreground" />
                )}
                <span className="w-20 font-mono text-muted-foreground text-xs">{gate.id}</span>
                <Badge variant="outline" className="w-28 justify-center text-xs">
                  {typeLabels[gate.type]}
                </Badge>
                <span className="flex-1 text-sm">{gate.findingTitle}</span>
                <span className="text-muted-foreground text-xs">{gate.findingId}</span>
                <Badge className={cfg.color}>
                  <StatusIcon className="mr-1 h-3 w-3" /> {cfg.label}
                </Badge>
                <span className="text-muted-foreground text-xs">{gate.votes.length} votes</span>
                <span className="text-muted-foreground text-xs">{gate.created}</span>
              </div>

              {isExpanded && (
                <CardContent className="border-t pt-4">
                  <div className="grid gap-4 lg:grid-cols-2">
                    {/* Evidence */}
                    <div>
                      <h4 className="mb-2 font-semibold text-sm">{t("Evidence")}</h4>
                      {gate.evidence.length === 0 && (
                        <p className="text-muted-foreground text-xs">{t("No evidence collected yet")}</p>
                      )}
                      {gate.evidence.map((ev, i) => (
                        <div key={i} className="mb-2 rounded border bg-muted/50 p-2">
                          <Badge variant="outline" className="mb-1 text-xs">{ev.type}</Badge>
                          <pre className="overflow-x-auto text-xs">{ev.content}</pre>
                        </div>
                      ))}
                    </div>

                    {/* Votes */}
                    <div>
                      <h4 className="mb-2 font-semibold text-sm">{t("Votes")}</h4>
                      {gate.votes.length === 0 && (
                        <p className="text-muted-foreground text-xs">{t("No votes yet")}</p>
                      )}
                      {gate.votes.map((vote, i) => (
                        <div key={i} className="mb-2 rounded border p-2">
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-xs">{vote.agent}</span>
                            <Badge className={vote.verdict === "approve" ? "bg-green-500/10 text-green-600" : "bg-red-500/10 text-red-600"}>
                              {vote.verdict === "approve" ? (
                                <ThumbsUpIcon className="mr-1 h-3 w-3" />
                              ) : (
                                <ThumbsDownIcon className="mr-1 h-3 w-3" />
                              )}
                              {vote.verdict}
                            </Badge>
                          </div>
                          <div className="mt-1">
                            <div className="mb-1 flex items-center justify-between text-xs">
                              <span className="text-muted-foreground">{t("Confidence")}</span>
                              <span>{vote.confidence}%</span>
                            </div>
                            <div className="h-1.5 w-full rounded-full bg-muted">
                              <div
                                className="h-1.5 rounded-full bg-primary"
                                style={{ width: `${vote.confidence}%` }}
                              />
                            </div>
                          </div>
                          <p className="mt-1 text-muted-foreground text-xs">{vote.reason}</p>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Action buttons for pending/needs_review */}
                  {(gate.status === "pending" || gate.status === "needs_review") && (
                    <div className="mt-4 flex gap-2 border-t pt-4">
                      <Button size="sm" className="bg-green-600 hover:bg-green-700">
                        <ThumbsUpIcon className="mr-1 h-3 w-3" /> {t("Approve")}
                      </Button>
                      <Button size="sm" variant="destructive">
                        <ThumbsDownIcon className="mr-1 h-3 w-3" /> {t("Reject")}
                      </Button>
                      <Input placeholder={t("Reasoning...")} className="flex-1 text-sm" />
                    </div>
                  )}
                </CardContent>
              )}
            </Card>
          );
        })}
      </div>
    </div>
  );
}
