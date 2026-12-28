"use client";

import * as React from "react";

import { BugIcon, CodeIcon, FileUpIcon, FilterIcon, PlayIcon, ZapIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

const FUZZ_TECHNIQUES = [
  { id: "sqli", label: "SQL Injection", count: 847, color: "text-red-500" },
  { id: "xss", label: "XSS Payloads", count: 1203, color: "text-orange-500" },
  { id: "ssrf", label: "SSRF Vectors", count: 312, color: "text-yellow-500" },
  { id: "idor", label: "IDOR / BOLA", count: 156, color: "text-blue-500" },
  { id: "auth", label: "Auth Bypass", count: 234, color: "text-purple-500" },
  { id: "rce", label: "Command Injection", count: 567, color: "text-red-600" },
  { id: "path", label: "Path Traversal", count: 423, color: "text-green-500" },
  { id: "template", label: "SSTI", count: 189, color: "text-pink-500" },
  { id: "graphql", label: "GraphQL Abuse", count: 95, color: "text-cyan-500" },
];

const MOCK_ENDPOINTS = [
  { id: "ep-1", method: "POST", path: "/api/v2/users/login", params: 3, status: "vuln" as const, findings: 2, requests: 1247 },
  { id: "ep-2", method: "GET", path: "/api/v2/users/{id}/profile", params: 1, status: "vuln" as const, findings: 1, requests: 893 },
  { id: "ep-3", method: "PUT", path: "/api/v2/orders/{id}", params: 5, status: "done" as const, findings: 0, requests: 2156 },
  { id: "ep-4", method: "POST", path: "/api/v2/files/upload", params: 2, status: "fuzzing" as const, findings: 0, requests: 456 },
  { id: "ep-5", method: "DELETE", path: "/api/v2/admin/users/{id}", params: 1, status: "pending" as const, findings: 0, requests: 0 },
  { id: "ep-6", method: "POST", path: "/graphql", params: 0, status: "done" as const, findings: 3, requests: 3421 },
];

const MOCK_REQUEST = {
  method: "POST",
  url: "/api/v2/users/login",
  headers: { "Content-Type": "application/json", Authorization: "Bearer eyJhbG..." },
  body: '{"username": "admin OR 1=1--", "password": "test", "otp": "000000"}',
  response: { status: 500, body: '{"error": "near syntax error", "detail": "SQLite3 SQLException"}' },
};

function MethodBadge({ method }: { method: string }) {
  const colors: Record<string, string> = { GET: "bg-green-500/10 text-green-500", POST: "bg-blue-500/10 text-blue-500", PUT: "bg-yellow-500/10 text-yellow-500", DELETE: "bg-red-500/10 text-red-500" };
  return <span className={`rounded px-1.5 py-0.5 font-mono text-xs font-semibold ${colors[method] ?? ""}`}>{method}</span>;
}

function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { variant: "default" | "secondary" | "destructive" | "outline"; label: string }> = {
    pending: { variant: "outline", label: "Pending" }, fuzzing: { variant: "secondary", label: "Fuzzing..." }, done: { variant: "default", label: "Done" }, vuln: { variant: "destructive", label: "Vulnerable" },
  };
  const item = map[status] ?? map.pending;
  return <Badge variant={item.variant}>{item.label}</Badge>;
}

export default function APIFuzzerPage() {
  const [apiType, setApiType] = React.useState<"rest" | "graphql">("rest");
  const [selectedEndpoint, setSelectedEndpoint] = React.useState("ep-1");
  const totalFindings = MOCK_ENDPOINTS.reduce((s, e) => s + e.findings, 0);
  const totalRequests = MOCK_ENDPOINTS.reduce((s, e) => s + e.requests, 0);

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("API Fuzzing Engine")}</h1>
          <p className="text-muted-foreground">{t("Automated API security testing with intelligent payload generation")}</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline"><FileUpIcon className="mr-2 h-4 w-4" />{t("Import OpenAPI")}</Button>
          <Button><PlayIcon className="mr-2 h-4 w-4" />{t("Start Fuzzing")}</Button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Endpoints")}</CardTitle><CodeIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{MOCK_ENDPOINTS.length}</div><p className="text-muted-foreground text-xs">{t("discovered endpoints")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Findings")}</CardTitle><BugIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{totalFindings}</div><p className="text-muted-foreground text-xs">{t("vulnerabilities found")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Requests Sent")}</CardTitle><ZapIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{totalRequests.toLocaleString()}</div><p className="text-muted-foreground text-xs">{t("total fuzz requests")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Techniques")}</CardTitle><FilterIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{FUZZ_TECHNIQUES.length}</div><p className="text-muted-foreground text-xs">{t("fuzzing categories")}</p></CardContent></Card>
      </div>

      <div className="flex gap-2">
        <Button variant={apiType === "rest" ? "default" : "outline"} onClick={() => setApiType("rest")}>{t("REST API")}</Button>
        <Button variant={apiType === "graphql" ? "default" : "outline"} onClick={() => setApiType("graphql")}>{t("GraphQL")}</Button>
      </div>

      <Card>
        <CardHeader><CardTitle>{t("Fuzzing Techniques")}</CardTitle><CardDescription>{t("Payload categories and their available vectors")}</CardDescription></CardHeader>
        <CardContent>
          <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
            {FUZZ_TECHNIQUES.map((tech) => (
              <div key={tech.id} className="rounded-lg border p-3 transition-colors hover:bg-accent/50">
                <p className={`font-semibold text-sm ${tech.color}`}>{tech.label}</p>
                <p className="text-muted-foreground text-xs">{tech.count} payloads</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>{t("Endpoints")}</CardTitle><CardDescription>{t("Discovered API endpoints and their fuzz status")}</CardDescription></CardHeader>
          <CardContent>
            <div className="space-y-2">
              {MOCK_ENDPOINTS.map((ep) => (
                <button key={ep.id} onClick={() => setSelectedEndpoint(ep.id)} className={`flex w-full items-center justify-between rounded-lg border p-3 text-left transition-colors hover:bg-accent/50 ${selectedEndpoint === ep.id ? "border-primary bg-accent" : ""}`}>
                  <div className="flex items-center gap-3">
                    <MethodBadge method={ep.method} />
                    <div><p className="font-mono text-sm">{ep.path}</p><p className="text-muted-foreground text-xs">{ep.params} params · {ep.requests} reqs</p></div>
                  </div>
                  <div className="flex items-center gap-2">
                    {ep.findings > 0 && <Badge variant="destructive" className="text-xs">{ep.findings}</Badge>}
                    <StatusBadge status={ep.status} />
                  </div>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>{t("Request / Response Viewer")}</CardTitle><CardDescription>{t("Inspect the triggering request and server response")}</CardDescription></CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div>
                <p className="mb-1 font-medium text-xs text-muted-foreground">{t("REQUEST")}</p>
                <div className="rounded-lg bg-muted p-3 font-mono text-xs">
                  <p className="text-primary">{MOCK_REQUEST.method} {MOCK_REQUEST.url}</p>
                  {Object.entries(MOCK_REQUEST.headers).map(([k, v]) => <p key={k}><span className="text-muted-foreground">{k}:</span> {v}</p>)}
                  <p className="mt-2 whitespace-pre-wrap break-all text-orange-500">{MOCK_REQUEST.body}</p>
                </div>
              </div>
              <div>
                <p className="mb-1 font-medium text-xs text-muted-foreground">{t("RESPONSE")}</p>
                <div className="rounded-lg bg-muted p-3 font-mono text-xs">
                  <p className="text-red-500">HTTP {MOCK_REQUEST.response.status}</p>
                  <p className="mt-1 whitespace-pre-wrap break-all">{MOCK_REQUEST.response.body}</p>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
