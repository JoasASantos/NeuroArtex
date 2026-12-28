"use client";

import * as React from "react";

import { AlertTriangleIcon, CloudIcon, LayersIcon, PlayIcon, ShieldAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

type CloudProvider = "aws" | "azure" | "gcp";

interface PrivescTechnique {
  id: string;
  provider: CloudProvider;
  name: string;
  severity: "critical" | "high" | "medium";
  description: string;
  permissions: string[];
  chainable: boolean;
}

const TECHNIQUES: PrivescTechnique[] = [
  { id: "aws-1", provider: "aws", name: "IAM PassRole + Lambda", severity: "critical", description: "Create Lambda with high-priv role via iam:PassRole", permissions: ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], chainable: true },
  { id: "aws-2", provider: "aws", name: "EC2 Instance Profile Abuse", severity: "high", description: "Attach admin role to EC2 via instance profile modification", permissions: ["iam:PassRole", "ec2:AssociateIamInstanceProfile"], chainable: true },
  { id: "aws-3", provider: "aws", name: "SSM RunCommand", severity: "high", description: "Execute commands on EC2 instances via SSM with existing role", permissions: ["ssm:SendCommand"], chainable: false },
  { id: "aws-4", provider: "aws", name: "STS AssumeRole Chain", severity: "critical", description: "Chain role assumptions to reach admin via trust policies", permissions: ["sts:AssumeRole"], chainable: true },
  { id: "az-1", provider: "azure", name: "Managed Identity Token Theft", severity: "critical", description: "Extract MSI tokens from IMDS endpoint on compromised VM", permissions: ["VM access"], chainable: true },
  { id: "az-2", provider: "azure", name: "Automation RunAs Abuse", severity: "high", description: "Use Automation Account RunAs cert for subscription access", permissions: ["Automation Contributor"], chainable: true },
  { id: "az-3", provider: "azure", name: "Key Vault Access Policy", severity: "high", description: "Read secrets from Key Vault via overprivileged access policy", permissions: ["Key Vault Reader"], chainable: false },
  { id: "gcp-1", provider: "gcp", name: "Service Account Key Creation", severity: "critical", description: "Create keys for high-privilege service accounts", permissions: ["iam.serviceAccountKeys.create"], chainable: true },
  { id: "gcp-2", provider: "gcp", name: "Compute Instance SA", severity: "high", description: "Access default SA token from Compute Engine metadata", permissions: ["compute.instances.get"], chainable: true },
  { id: "gcp-3", provider: "gcp", name: "Cloud Functions SA Abuse", severity: "high", description: "Deploy function with privileged SA and invoke", permissions: ["cloudfunctions.functions.create", "iam.serviceAccounts.actAs"], chainable: true },
];

const CHAIN_STEPS = [
  { step: 1, action: "IMDS Token Retrieval", detail: "curl 169.254.169.254/latest/meta-data/iam/security-credentials/", status: "done" },
  { step: 2, action: "Enumerate IAM Permissions", detail: "aws sts get-caller-identity + enumerate via bruteforce", status: "done" },
  { step: 3, action: "PassRole to Lambda", detail: "Create Lambda with AdminRole, invoke to get session", status: "running" },
  { step: 4, action: "AssumeRole to Org Admin", detail: "Cross-account trust chain to management account", status: "pending" },
];

function SeverityBadge({ severity }: { severity: string }) {
  const variant = severity === "critical" ? "destructive" : severity === "high" ? "default" : "secondary";
  return <Badge variant={variant}>{severity.toUpperCase()}</Badge>;
}

function ProviderLabel({ provider }: { provider: CloudProvider }) {
  const labels: Record<CloudProvider, string> = { aws: "AWS", azure: "Azure", gcp: "GCP" };
  const colors: Record<CloudProvider, string> = { aws: "text-orange-500", azure: "text-blue-500", gcp: "text-red-500" };
  return <span className={`font-semibold text-xs ${colors[provider]}`}>{labels[provider]}</span>;
}

export default function CloudPrivescPage() {
  const [activeTab, setActiveTab] = React.useState<CloudProvider>("aws");
  const filteredTechniques = TECHNIQUES.filter((tech) => tech.provider === activeTab);
  const providerCounts = { aws: TECHNIQUES.filter((x) => x.provider === "aws").length, azure: TECHNIQUES.filter((x) => x.provider === "azure").length, gcp: TECHNIQUES.filter((x) => x.provider === "gcp").length };

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Cloud Privilege Escalation")}</h1>
          <p className="text-muted-foreground">{t("Discover and chain cloud IAM misconfigurations for privilege escalation")}</p>
        </div>
        <Button><PlayIcon className="mr-2 h-4 w-4" />{t("Run Assessment")}</Button>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Techniques")}</CardTitle><ShieldAlertIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{TECHNIQUES.length}</div><p className="text-muted-foreground text-xs">{t("privesc paths found")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Critical")}</CardTitle><AlertTriangleIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{TECHNIQUES.filter((x) => x.severity === "critical").length}</div><p className="text-muted-foreground text-xs">{t("critical findings")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Chainable")}</CardTitle><LayersIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">{TECHNIQUES.filter((x) => x.chainable).length}</div><p className="text-muted-foreground text-xs">{t("chain-eligible paths")}</p></CardContent></Card>
        <Card><CardHeader className="flex flex-row items-center justify-between pb-2"><CardTitle className="font-medium text-sm">{t("Providers")}</CardTitle><CloudIcon className="h-4 w-4 text-muted-foreground" /></CardHeader><CardContent><div className="font-bold text-2xl">3</div><p className="text-muted-foreground text-xs">{t("cloud platforms")}</p></CardContent></Card>
      </div>

      <div className="flex gap-2">
        {(["aws", "azure", "gcp"] as const).map((provider) => (
          <Button key={provider} variant={activeTab === provider ? "default" : "outline"} onClick={() => setActiveTab(provider)}>
            <ProviderLabel provider={provider} /><span className="ml-2">{providerCounts[provider]} techniques</span>
          </Button>
        ))}
      </div>

      <Card>
        <CardHeader><CardTitle>{t("Privilege Escalation Techniques")}</CardTitle><CardDescription>{t("Identified paths for")} {activeTab.toUpperCase()}</CardDescription></CardHeader>
        <CardContent>
          <div className="grid gap-3 sm:grid-cols-2">
            {filteredTechniques.map((tech) => (
              <div key={tech.id} className="rounded-lg border p-4 transition-colors hover:bg-accent/50">
                <div className="flex items-center justify-between"><p className="font-semibold text-sm">{tech.name}</p><SeverityBadge severity={tech.severity} /></div>
                <p className="mt-2 text-muted-foreground text-xs">{tech.description}</p>
                <div className="mt-3 flex flex-wrap gap-1">{tech.permissions.map((perm) => <Badge key={perm} variant="outline" className="font-mono text-xs">{perm}</Badge>)}</div>
                {tech.chainable && <p className="mt-2 text-xs text-primary"><LayersIcon className="mr-1 inline h-3 w-3" />{t("Chainable with other techniques")}</p>}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>{t("Chain Execution Viewer")}</CardTitle><CardDescription>{t("Live execution progress of a privilege escalation chain")}</CardDescription></CardHeader>
        <CardContent>
          <div className="space-y-3">
            {CHAIN_STEPS.map((step) => (
              <div key={step.step} className="flex items-start gap-4 rounded-lg border p-3 transition-colors hover:bg-accent/50">
                <div className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-sm font-semibold ${step.status === "done" ? "bg-green-500/10 text-green-500" : step.status === "running" ? "bg-yellow-500/10 text-yellow-500" : "bg-muted text-muted-foreground"}`}>{step.step}</div>
                <div className="flex-1"><p className="font-medium text-sm">{step.action}</p><p className="font-mono text-muted-foreground text-xs">{step.detail}</p></div>
                <Badge variant={step.status === "done" ? "default" : step.status === "running" ? "secondary" : "outline"}>{step.status}</Badge>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>{t("IMDS Probe Results")}</CardTitle><CardDescription>{t("Instance Metadata Service enumeration")}</CardDescription></CardHeader>
        <CardContent>
          <div className="rounded-lg bg-muted p-4 font-mono text-xs">
            <p className="text-green-500">$ curl -s http://169.254.169.254/latest/meta-data/</p>
            <p className="mt-1 text-muted-foreground">ami-id</p>
            <p className="text-muted-foreground">instance-id</p>
            <p className="text-muted-foreground">instance-type</p>
            <p className="text-primary">iam/</p>
            <p className="text-muted-foreground">local-hostname</p>
            <p className="mt-3 text-green-500">$ curl -s .../iam/security-credentials/</p>
            <p className="mt-1 text-primary">WebAppRole</p>
            <p className="mt-3 text-green-500">$ curl -s .../iam/security-credentials/WebAppRole</p>
            <p className="mt-1 text-orange-500">{"{"}</p>
            <p className="text-orange-500">  &quot;AccessKeyId&quot;: &quot;ASIA...XXXX&quot;,</p>
            <p className="text-orange-500">  &quot;SecretAccessKey&quot;: &quot;wJalrX...REDACTED&quot;,</p>
            <p className="text-orange-500">  &quot;Token&quot;: &quot;IQoJb3Jp...REDACTED&quot;</p>
            <p className="text-orange-500">{"}"}</p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
