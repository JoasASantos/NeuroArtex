"use client";

import * as React from "react";

import {
  BookmarkIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ClockIcon,
  FilterIcon,
  MessageSquareIcon,
  PauseIcon,
  PlayIcon,
  WrenchIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

type SessionStatus = "active" | "paused" | "resumed" | "completed";

interface SessionMessage {
  role: "system" | "assistant" | "tool";
  content: string;
  timestamp: string;
}

interface Checkpoint {
  id: string;
  label: string;
  timestamp: string;
  messageIndex: number;
}

interface Session {
  id: string;
  workerType: string;
  model: string;
  status: SessionStatus;
  startedAt: string;
  lastActivity: string;
  messagesCount: number;
  toolCalls: number;
  messages: SessionMessage[];
  checkpoints: Checkpoint[];
}

const STATUS_STYLES: Record<SessionStatus, { bg: string; text: string }> = {
  active: { bg: "bg-green-500/15", text: "text-green-600 dark:text-green-400" },
  paused: { bg: "bg-yellow-500/15", text: "text-yellow-600 dark:text-yellow-400" },
  resumed: { bg: "bg-blue-500/15", text: "text-blue-600 dark:text-blue-400" },
  completed: { bg: "bg-muted", text: "text-muted-foreground" },
};

const MOCK_SESSIONS: Session[] = [
  {
    id: "sess-a1b2c3d4",
    workerType: "recon",
    model: "claude-sonnet-5-6",
    status: "active",
    startedAt: "2026-12-28 09:15:00",
    lastActivity: "2026-12-28 09:42:17",
    messagesCount: 34,
    toolCalls: 12,
    messages: [
      { role: "system", content: "Starting recon workflow for target: example.com", timestamp: "09:15:00" },
      {
        role: "assistant",
        content: "Running subdomain enumeration with subfinder and amass...",
        timestamp: "09:15:02",
      },
      { role: "tool", content: "subfinder: found 47 subdomains", timestamp: "09:16:30" },
      {
        role: "assistant",
        content: "Subdomain enum complete. Found 47 unique subs. Starting port scan on top 20...",
        timestamp: "09:16:31",
      },
      { role: "tool", content: "nmap: 20 hosts scanned, 83 open ports found", timestamp: "09:22:15" },
      {
        role: "assistant",
        content: "Port scan done. Identified 3 web servers, 2 mail servers, 1 FTP. Running nuclei on web targets...",
        timestamp: "09:22:16",
      },
    ],
    checkpoints: [
      { id: "cp-1", label: "After subdomain enum", timestamp: "09:16:31", messageIndex: 3 },
      { id: "cp-2", label: "After port scan", timestamp: "09:22:16", messageIndex: 5 },
    ],
  },
  {
    id: "sess-e5f6g7h8",
    workerType: "exploit",
    model: "claude-opus-5-6",
    status: "paused",
    startedAt: "2026-12-28 08:30:00",
    lastActivity: "2026-12-28 09:10:44",
    messagesCount: 56,
    toolCalls: 23,
    messages: [
      { role: "system", content: "Exploit development workflow for CVE-2026-XXXX", timestamp: "08:30:00" },
      {
        role: "assistant",
        content: "Analyzing vulnerability details and setting up environment...",
        timestamp: "08:30:05",
      },
      { role: "tool", content: "exploit-db: PoC available, verifying...", timestamp: "08:35:12" },
      { role: "assistant", content: "PoC verified. Adapting payload for target environment...", timestamp: "08:35:14" },
    ],
    checkpoints: [{ id: "cp-3", label: "Environment ready", timestamp: "08:35:14", messageIndex: 3 }],
  },
  {
    id: "sess-i9j0k1l2",
    workerType: "code-audit",
    model: "claude-opus-5-6",
    status: "resumed",
    startedAt: "2026-12-28 07:00:00",
    lastActivity: "2026-12-28 09:38:22",
    messagesCount: 128,
    toolCalls: 45,
    messages: [
      { role: "system", content: "Code audit of web application src/", timestamp: "07:00:00" },
      { role: "assistant", content: "Starting SAST scan across 342 source files...", timestamp: "07:00:02" },
    ],
    checkpoints: [],
  },
  {
    id: "sess-m3n4o5p6",
    workerType: "report",
    model: "claude-sonnet-5-6",
    status: "completed",
    startedAt: "2026-12-28 06:00:00",
    lastActivity: "2026-12-28 06:45:00",
    messagesCount: 22,
    toolCalls: 8,
    messages: [
      { role: "system", content: "Generate pentest report for engagement ENG-2026-042", timestamp: "06:00:00" },
      {
        role: "assistant",
        content: "Collecting findings from database... 14 findings across 3 severity levels.",
        timestamp: "06:00:03",
      },
    ],
    checkpoints: [],
  },
];

export default function WorkerSessionsPage() {
  const [expandedSession, setExpandedSession] = React.useState<string | null>(null);
  const [statusFilter, setStatusFilter] = React.useState<string>("all");
  const [typeFilter, setTypeFilter] = React.useState<string>("all");

  const filtered = MOCK_SESSIONS.filter((s) => {
    if (statusFilter !== "all" && s.status !== statusFilter) return false;
    if (typeFilter !== "all" && s.workerType !== typeFilter) return false;
    return true;
  });

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Worker Sessions")}</h1>
          <p className="text-muted-foreground">
            {t("Active work sessions with checkpoints, history, and resume capability")}
          </p>
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-4 gap-4">
        {(["active", "paused", "resumed", "completed"] as SessionStatus[]).map((status) => {
          const count = MOCK_SESSIONS.filter((s) => s.status === status).length;
          const styles = STATUS_STYLES[status];
          return (
            <Card key={status}>
              <CardContent className="pt-4 pb-3 text-center">
                <div className="font-bold text-2xl">{count}</div>
                <Badge className={`${styles.bg} ${styles.text} mt-1 border-0`}>
                  {status.charAt(0).toUpperCase() + status.slice(1)}
                </Badge>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Filters */}
      <div className="flex items-center gap-3">
        <FilterIcon className="h-4 w-4 text-muted-foreground" />
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="h-8 w-36 text-xs">
            <SelectValue placeholder={t("Status")} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All Statuses")}</SelectItem>
            <SelectItem value="active">{t("Active")}</SelectItem>
            <SelectItem value="paused">{t("Paused")}</SelectItem>
            <SelectItem value="resumed">{t("Resumed")}</SelectItem>
            <SelectItem value="completed">{t("Completed")}</SelectItem>
          </SelectContent>
        </Select>
        <Select value={typeFilter} onValueChange={setTypeFilter}>
          <SelectTrigger className="h-8 w-36 text-xs">
            <SelectValue placeholder={t("Worker Type")} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All Types")}</SelectItem>
            <SelectItem value="recon">{t("Recon")}</SelectItem>
            <SelectItem value="exploit">{t("Exploit")}</SelectItem>
            <SelectItem value="code-audit">{t("Code Audit")}</SelectItem>
            <SelectItem value="report">{t("Report")}</SelectItem>
            <SelectItem value="c2">{t("C2")}</SelectItem>
            <SelectItem value="mobile">{t("Mobile")}</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {/* Sessions List */}
      <div className="space-y-3">
        {filtered.map((session) => {
          const isExpanded = expandedSession === session.id;
          const styles = STATUS_STYLES[session.status];
          return (
            <Card key={session.id} className="overflow-hidden">
              <div
                className="flex cursor-pointer items-center gap-4 p-4 transition-colors hover:bg-muted/30"
                onClick={() => setExpandedSession(isExpanded ? null : session.id)}
              >
                {isExpanded ? (
                  <ChevronDownIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                ) : (
                  <ChevronRightIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                )}

                <div className="grid flex-1 grid-cols-7 items-center gap-4 text-sm">
                  <span className="font-mono text-xs">{session.id}</span>
                  <Badge variant="outline" className="w-fit text-[10px]">
                    {session.workerType}
                  </Badge>
                  <span className="font-mono text-muted-foreground text-xs">
                    {session.model.split("-").slice(-2).join("-")}
                  </span>
                  <Badge className={`${styles.bg} ${styles.text} w-fit border-0 text-[10px]`}>{session.status}</Badge>
                  <span className="text-muted-foreground text-xs">{session.startedAt.split(" ")[1]}</span>
                  <span className="text-muted-foreground text-xs">{session.lastActivity.split(" ")[1]}</span>
                  <div className="flex items-center gap-3 text-muted-foreground text-xs">
                    <span className="flex items-center gap-1">
                      <MessageSquareIcon className="h-3 w-3" /> {session.messagesCount}
                    </span>
                    <span className="flex items-center gap-1">
                      <WrenchIcon className="h-3 w-3" /> {session.toolCalls}
                    </span>
                  </div>
                </div>

                <div className="flex shrink-0 gap-1.5" onClick={(e) => e.stopPropagation()}>
                  {session.status === "active" && (
                    <Button variant="outline" size="sm" className="h-7 text-xs">
                      <PauseIcon className="mr-1 h-3 w-3" /> {t("Pause")}
                    </Button>
                  )}
                  {(session.status === "paused" || session.status === "completed") && (
                    <Button variant="default" size="sm" className="h-7 text-xs">
                      <PlayIcon className="mr-1 h-3 w-3" /> {t("Resume")}
                    </Button>
                  )}
                  <Button variant="outline" size="sm" className="h-7 text-xs">
                    <BookmarkIcon className="mr-1 h-3 w-3" /> {t("Checkpoint")}
                  </Button>
                </div>
              </div>

              {isExpanded && (
                <div className="space-y-4 border-t px-4 pb-4">
                  {/* Checkpoints */}
                  {session.checkpoints.length > 0 && (
                    <div className="pt-3">
                      <div className="mb-2 font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                        {t("Checkpoints")}
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {session.checkpoints.map((cp) => (
                          <button
                            key={cp.id}
                            className="flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs transition-colors hover:bg-accent hover:text-accent-foreground"
                          >
                            <BookmarkIcon className="h-3 w-3 text-primary" />
                            <span>{cp.label}</span>
                            <span className="text-muted-foreground">({cp.timestamp})</span>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Conversation */}
                  <div>
                    <div className="mb-2 font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                      {t("Conversation History")}
                    </div>
                    <div className="max-h-64 space-y-2 overflow-y-auto pr-2">
                      {session.messages.map((msg, i) => (
                        <div
                          key={i}
                          className={`rounded-lg px-3 py-2 text-xs ${
                            msg.role === "assistant"
                              ? "ml-4 bg-primary/10"
                              : msg.role === "tool"
                                ? "ml-8 border border-border/50 bg-muted font-mono"
                                : "bg-muted/50"
                          }`}
                        >
                          <div className="mb-0.5 flex items-center gap-2">
                            <Badge variant="outline" className="h-4 text-[9px]">
                              {msg.role}
                            </Badge>
                            <span className="flex items-center gap-0.5 text-muted-foreground">
                              <ClockIcon className="h-2.5 w-2.5" /> {msg.timestamp}
                            </span>
                          </div>
                          <div>{msg.content}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </div>
  );
}
