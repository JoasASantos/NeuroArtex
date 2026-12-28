"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  BoxIcon,
  KeyIcon,
  LayersIcon,
  NetworkIcon,
  ServerIcon,
  ShieldAlertIcon,
  ZapIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

interface EscapeVector {
  id: string;
  name: string;
  cve: string;
  severity: "critical" | "high" | "medium";
  runtime: string;
  description: string;
  mitigated: boolean;
}

interface K8sResource {
  id: string;
  kind: string;
  name: string;
  namespace: string;
  issues: string[];
}

const ESCAPE_VECTORS: EscapeVector[] = [
  { id: "ev-1", name: "Privileged Container Mount", cve: "N/A", severity: "critical", runtime: "Docker/containerd", description: "Host filesystem access via privileged mode + nsenter", mitigated: false },
  { id: "ev-2", name: "CVE-2024-21626 (Leaky Vessels)", cve: "CVE-2024-21626", severity: "critical", runtime: "runc < 1.1.12", description: "Working directory file descriptor leak allows host access", mitigated: true },
  { id: "ev-3", name: "cgroup v1 Release Agent", cve: "N/A", severity: "high", runtime: "Docker (cgroup v1)", description: "Execute on host via cgroup notify_on_release", mitigated: false },
  { id: "ev-4", name: "Host PID Namespace", cve: "N/A", severity: "high", runtime: "Any", description: "Process injection via shared PID namespace", mitigated: false },
  { id: "ev-5", name: "CVE-2022-0185 (FSConfig)", cve: "CVE-2022-0185", severity: "critical", runtime: "Linux < 5.16.2", description: "Heap overflow in legacy_parse_param for unpriv escape", mitigated: true },
  { id: "ev-6", name: "Docker Socket Mount", cve: "N/A", severity: "critical", runtime: "Docker", description: "Create privileged container via mounted docker.sock", mitigated: false },
];

const K8S_RESOURCES: K8sResource[] = [
  { id: "k8-1", kind: "ServiceAccount", name: "default", namespace: "kube-system", issues: ["cluster-admin binding", "auto-mount token"] },
  { id: "k8-2", kind: "Pod", name: "monitoring-agent", namespace: "monitoring", issues: ["hostNetwork: true", "privileged: true"] },
  { id: "k8-3", kind: "ClusterRole", name: "debug-role", namespace: "default", issues: ["pods/exec", "secrets list"] },
  { id: "k8-4", kind: "Secret", name: "db-credentials", namespace: "production", issues: ["plaintext values", "no RBAC restriction"] },
  { id: "k8-5", kind: "Pod", name: "jenkins-runner", namespace: "ci", issues: ["docker.sock mounted", "runAsRoot: true"] },
];

const RBAC_FINDINGS = [
  { principal: "system:anonymous", permissions: "list pods, get services", risk: "high" },
  { principal: "default:default", permissions: "get secrets (all ns)", risk: "critical" },
  { principal: "ci:jenkins-sa", permissions: "create pods, exec pods", risk: "high" },
  { principal: "monitoring:prometheus", permissions: "list all resources", risk: "medium" },
];

const POD_TO_NODE_STEPS = [
  { step: 1, action: "Enumerate service account permissions", detail: "kubectl auth can-i --list" },
  { step: 2, action: "Read secrets from accessible namespaces", detail: "kubectl get secrets -A" },
  { step: 3, action: "Create privileged pod or exploit escape vector", detail: "Mount hostPath: /" },
  { step: 4, action: "Access node filesystem and kubelet creds", detail: "/var/lib/kubelet/config.yaml" },
  { step: 5, action: "Pivot to other nodes using kubelet cert", detail: "Authenticate to API server as node" },
];

function SeverityBadge({ severity }: { severity: string }) {
  const variant = severity === "critical" ? "destructive" : severity === "high" ? "default" : "secondary";
  return <Badge variant={variant}>{severity.toUpperCase()}</Badge>;
}

export default function ContainerK8sPage() {
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Container & Kubernetes Attack Surface")}</h1>
          <p className="text-muted-foreground">
            {t("Discover escape vectors, enumerate K8s resources, and analyze RBAC misconfigurations")}
          </p>
        </div>
        <Button>
          <ZapIcon className="mr-2 h-4 w-4" />
          {t("Run Enumeration")}
        </Button>
      </div>

      {/* Stats */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Escape Vectors")}</CardTitle>
            <AlertTriangleIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{ESCAPE_VECTORS.filter((e) => !e.mitigated).length}</div>
            <p className="text-muted-foreground text-xs">{t("exploitable escapes")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("K8s Resources")}</CardTitle>
            <BoxIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{K8S_RESOURCES.length}</div>
            <p className="text-muted-foreground text-xs">{t("misconfigured resources")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("RBAC Issues")}</CardTitle>
            <KeyIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{RBAC_FINDINGS.length}</div>
            <p className="text-muted-foreground text-xs">{t("overprivileged identities")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Pivot Steps")}</CardTitle>
            <NetworkIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{POD_TO_NODE_STEPS.length}</div>
            <p className="text-muted-foreground text-xs">{t("pod-to-node chain")}</p>
          </CardContent>
        </Card>
      </div>

      {/* Escape Vectors Table */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Container Escape Vectors")}</CardTitle>
          <CardDescription>{t("Known container breakout techniques and their applicability")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {ESCAPE_VECTORS.map((ev) => (
              <div
                key={ev.id}
                className={`flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50 ${
                  ev.mitigated ? "opacity-60" : ""
                }`}
              >
                <div className="flex items-center gap-4">
                  <ShieldAlertIcon className={`h-5 w-5 ${ev.mitigated ? "text-muted-foreground" : "text-red-500"}`} />
                  <div>
                    <p className="font-medium">{ev.name}</p>
                    <p className="text-muted-foreground text-sm">{ev.description}</p>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <Badge variant="outline">{ev.runtime}</Badge>
                  {ev.cve !== "N/A" && <Badge variant="secondary">{ev.cve}</Badge>}
                  <SeverityBadge severity={ev.severity} />
                  {ev.mitigated && <Badge variant="outline">Mitigated</Badge>}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* K8s Enumeration */}
        <Card>
          <CardHeader>
            <CardTitle>{t("Kubernetes Enumeration")}</CardTitle>
            <CardDescription>{t("Misconfigured resources discovered in the cluster")}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {K8S_RESOURCES.map((res) => (
                <div key={res.id} className="rounded-lg border p-3 transition-colors hover:bg-accent/50">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="font-medium text-sm">{res.kind}/{res.name}</p>
                      <p className="text-muted-foreground text-xs">ns: {res.namespace}</p>
                    </div>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {res.issues.map((issue) => (
                      <Badge key={issue} variant="destructive" className="text-xs">{issue}</Badge>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* RBAC Analysis */}
        <Card>
          <CardHeader>
            <CardTitle>{t("RBAC Analysis")}</CardTitle>
            <CardDescription>{t("Overprivileged service accounts and identities")}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {RBAC_FINDINGS.map((rb, i) => (
                <div key={i} className="rounded-lg border p-3 transition-colors hover:bg-accent/50">
                  <div className="flex items-center justify-between">
                    <p className="font-medium text-sm">{rb.principal}</p>
                    <Badge variant={rb.risk === "critical" ? "destructive" : rb.risk === "high" ? "default" : "secondary"}>
                      {rb.risk}
                    </Badge>
                  </div>
                  <p className="mt-1 text-muted-foreground text-xs">{rb.permissions}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Pod to Node Pivot */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Pod-to-Node Pivot Chain")}</CardTitle>
          <CardDescription>{t("Step-by-step escalation from pod compromise to node access")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {POD_TO_NODE_STEPS.map((step) => (
              <div key={step.step} className="flex items-start gap-4 rounded-lg border p-3 transition-colors hover:bg-accent/50">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary/10 font-semibold text-primary text-sm">
                  {step.step}
                </div>
                <div>
                  <p className="font-medium text-sm">{step.action}</p>
                  <p className="font-mono text-muted-foreground text-xs">{step.detail}</p>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
