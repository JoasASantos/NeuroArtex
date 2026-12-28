"use client";
import { useState } from "react";

const chains = {
  AWS: [
    { name: "S3 → Lambda → IAM Takeover", steps: ["S3 public bucket", "Lambda code injection", "IAM role assumption", "Account takeover"], severity: "critical" },
    { name: "SSRF → IMDSv1 → Cred Theft", steps: ["SSRF vulnerability", "IMDSv1 access", "Temporary credential theft", "Lateral to other services"], severity: "critical" },
    { name: "Cognito Misconfiguration", steps: ["Unauthenticated identity pool", "Assume role", "Privilege escalation"], severity: "high" },
  ],
  Azure: [
    { name: "Managed Identity → Key Vault", steps: ["Compromise VM with MI", "Access Key Vault", "Extract secrets", "Lateral movement"], severity: "critical" },
    { name: "App Registration Abuse", steps: ["Compromised app creds", "Graph API access", "Directory enumeration", "Privilege escalation"], severity: "high" },
  ],
  GCP: [
    { name: "SA Key → Project Takeover", steps: ["Leaked SA key", "IAM enumeration", "Role binding escalation", "Project admin"], severity: "critical" },
    { name: "Metadata API Abuse", steps: ["SSRF to metadata", "SA token theft", "Cross-project access"], severity: "high" },
  ],
};

export default function CloudPrivescPage() {
  const [provider, setProvider] = useState<"AWS"|"Azure"|"GCP">("AWS");
  return (
    <div className="p-6 space-y-6">
      <div><h1 className="text-2xl font-bold">Cloud Privilege Escalation</h1><p className="text-sm text-muted-foreground mt-1">Automated attack chains for AWS, Azure, and GCP</p></div>
      <div className="flex gap-2">{(["AWS","Azure","GCP"] as const).map(p => <button key={p} onClick={() => setProvider(p)} className={`px-4 py-2 text-sm rounded-md ${provider === p ? "bg-primary text-primary-foreground" : "bg-muted"}`}>{p}</button>)}</div>
      <div className="space-y-4">{chains[provider].map((c,i) => (
        <div key={i} className="border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="font-medium">{c.name}</h3>
            <span className={`px-2 py-0.5 rounded text-xs font-medium ${c.severity==="critical"?"bg-red-500/10 text-red-500":"bg-orange-500/10 text-orange-500"}`}>{c.severity}</span>
          </div>
          <div className="flex items-center gap-2">{c.steps.map((s,j) => (
            <><div key={j} className="px-3 py-1.5 bg-muted rounded text-xs">{s}</div>{j < c.steps.length-1 && <span className="text-muted-foreground">→</span>}</>
          ))}</div>
        </div>
      ))}</div>
    </div>
  );
}
