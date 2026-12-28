"use client";

import { useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CheckCircle, Clock, Users, XCircle } from "lucide-react";

type Strategy = "majority" | "unanimous" | "weighted" | "quorum";
type SessionStatus = "open" | "closed" | "expired";

interface VotingSession {
  id: string;
  topic: string;
  findingId: string;
  strategy: Strategy;
  status: SessionStatus;
  confirms: number;
  rejects: number;
  abstains: number;
  total: number;
  requiredVotes: number;
  confidence: number;
  outcome: string;
  createdAt: string;
}

const demoSessions: VotingSession[] = [
  { id: "vote-a1b2", topic: "SQLi on /api/users confirmed?", findingId: "F-001", strategy: "majority", status: "open", confirms: 2, rejects: 0, abstains: 0, total: 3, requiredVotes: 3, confidence: 0.0, outcome: "", createdAt: "2m ago" },
  { id: "vote-c3d4", topic: "RCE via deserialization valid?", findingId: "F-003", strategy: "weighted", status: "closed", confirms: 3, rejects: 1, abstains: 0, total: 4, requiredVotes: 2, confidence: 0.87, outcome: "confirmed", createdAt: "15m ago" },
  { id: "vote-e5f6", topic: "SSRF path to internal services", findingId: "F-005", strategy: "unanimous", status: "closed", confirms: 3, rejects: 0, abstains: 0, total: 3, requiredVotes: 3, confidence: 0.95, outcome: "confirmed", createdAt: "30m ago" },
  { id: "vote-g7h8", topic: "XSS in search — false positive?", findingId: "F-008", strategy: "majority", status: "closed", confirms: 0, rejects: 3, abstains: 1, total: 4, requiredVotes: 2, confidence: 0.82, outcome: "rejected", createdAt: "1h ago" },
  { id: "vote-i9j0", topic: "Privilege escalation via IDOR", findingId: "F-012", strategy: "quorum", status: "expired", confirms: 1, rejects: 0, abstains: 0, total: 1, requiredVotes: 3, confidence: 0.0, outcome: "expired", createdAt: "2h ago" },
];

const strategyLabels: Record<Strategy, string> = {
  majority: "Majority",
  unanimous: "Unanimous",
  weighted: "Weighted",
  quorum: "Quorum",
};

export default function VotingPage() {
  const [sessions] = useState<VotingSession[]>(demoSessions);
  const [filterStatus, setFilterStatus] = useState<string>("all");

  const filtered = filterStatus === "all" ? sessions : sessions.filter((s) => s.status === filterStatus);

  const totalOpen = sessions.filter((s) => s.status === "open").length;
  const totalConfirmed = sessions.filter((s) => s.outcome === "confirmed").length;
  const totalRejected = sessions.filter((s) => s.outcome === "rejected").length;
  const avgConfidence = sessions.filter((s) => s.confidence > 0).reduce((a, s) => a + s.confidence, 0) / (sessions.filter((s) => s.confidence > 0).length || 1);

  return (
    <div className="container mx-auto max-w-7xl space-y-6 p-6">
      <div>
        <h1 className="text-2xl font-bold">Multi-Agent Voting</h1>
        <p className="text-muted-foreground">Consensus-based validation of findings across agents</p>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Open Sessions</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <Clock className="h-5 w-5 text-yellow-500" />
              <span className="text-2xl font-bold">{totalOpen}</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Confirmed</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <CheckCircle className="h-5 w-5 text-green-500" />
              <span className="text-2xl font-bold">{totalConfirmed}</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Rejected</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <XCircle className="h-5 w-5 text-red-500" />
              <span className="text-2xl font-bold">{totalRejected}</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>Avg Confidence</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <Users className="h-5 w-5 text-blue-500" />
              <span className="text-2xl font-bold">{(avgConfidence * 100).toFixed(0)}%</span>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle>Voting Sessions</CardTitle>
            <div className="flex items-center gap-2">
              <Select value={filterStatus} onValueChange={setFilterStatus}>
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All</SelectItem>
                  <SelectItem value="open">Open</SelectItem>
                  <SelectItem value="closed">Closed</SelectItem>
                  <SelectItem value="expired">Expired</SelectItem>
                </SelectContent>
              </Select>
              <Button size="sm">
                <Users className="mr-1 h-4 w-4" />
                New Session
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Topic</TableHead>
                <TableHead>Finding</TableHead>
                <TableHead>Strategy</TableHead>
                <TableHead>Votes</TableHead>
                <TableHead>Progress</TableHead>
                <TableHead>Confidence</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Created</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((s) => {
                const pct = s.total > 0 ? (s.total / s.requiredVotes) * 100 : 0;
                return (
                  <TableRow key={s.id}>
                    <TableCell className="max-w-[250px] truncate font-medium">{s.topic}</TableCell>
                    <TableCell><Badge variant="outline">{s.findingId}</Badge></TableCell>
                    <TableCell><Badge variant="secondary">{strategyLabels[s.strategy]}</Badge></TableCell>
                    <TableCell>
                      <span className="text-green-600">{s.confirms}✓</span>
                      {" / "}
                      <span className="text-red-600">{s.rejects}✗</span>
                      {s.abstains > 0 ? <span className="text-muted-foreground"> / {s.abstains}—</span> : null}
                    </TableCell>
                    <TableCell className="w-32">
                      <Progress value={Math.min(pct, 100)} className="h-2" />
                      <span className="text-xs text-muted-foreground">{s.total}/{s.requiredVotes}</span>
                    </TableCell>
                    <TableCell>{s.confidence > 0 ? `${(s.confidence * 100).toFixed(0)}%` : "—"}</TableCell>
                    <TableCell>
                      <Badge variant={s.status === "open" ? "default" : s.outcome === "confirmed" ? "default" : "destructive"}>
                        {s.status === "open" ? "Open" : s.outcome || s.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground">{s.createdAt}</TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Strategy Configuration</CardTitle>
            <CardDescription>Default voting strategies per gate type</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {(["majority", "unanimous", "weighted", "quorum"] as Strategy[]).map((s) => (
              <div key={s} className="flex items-center justify-between rounded-md border p-3">
                <div>
                  <p className="font-medium">{strategyLabels[s]}</p>
                  <p className="text-sm text-muted-foreground">
                    {s === "majority" && "More than half must agree"}
                    {s === "unanimous" && "All voters must agree"}
                    {s === "weighted" && "Votes weighted by agent role/expertise"}
                    {s === "quorum" && "Minimum participation before majority rule"}
                  </p>
                </div>
                <Badge variant="outline">Active</Badge>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Role Weights</CardTitle>
            <CardDescription>Voting weight by agent role (weighted strategy)</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {[
              { role: "Lead", weight: 2.0 },
              { role: "Expert", weight: 1.8 },
              { role: "Senior", weight: 1.5 },
              { role: "Standard", weight: 1.0 },
              { role: "Junior", weight: 0.7 },
              { role: "Observer", weight: 0.3 },
            ].map((r) => (
              <div key={r.role} className="flex items-center justify-between">
                <span className="text-sm">{r.role}</span>
                <div className="flex items-center gap-2">
                  <Progress value={r.weight * 50} className="h-2 w-24" />
                  <span className="text-sm font-mono text-muted-foreground">{r.weight.toFixed(1)}x</span>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
