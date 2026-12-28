"use client";

import * as React from "react";

import { BrainIcon, SaveIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

const WORKER_TYPES = [
  { type: "recon", label: "Recon Worker", defaultModel: "claude-sonnet-5-6", desc: "Subdomain enumeration, port scanning, OSINT" },
  { type: "exploit", label: "Exploit Worker", defaultModel: "claude-opus-5-6", desc: "Vulnerability exploitation and payload generation" },
  { type: "c2", label: "C2 Worker", defaultModel: "claude-sonnet-5-6", desc: "C2 framework operations and beacon management" },
  { type: "mobile", label: "Mobile Worker", defaultModel: "claude-sonnet-5-6", desc: "Mobile app analysis and device instrumentation" },
  { type: "report", label: "Report Worker", defaultModel: "claude-haiku-5-5", desc: "Finding documentation and report generation" },
  { type: "code-audit", label: "Code Audit Worker", defaultModel: "claude-opus-5-6", desc: "Source code review and vulnerability detection" },
  { type: "cloud", label: "Cloud Worker", defaultModel: "claude-sonnet-5-6", desc: "Cloud infrastructure assessment (AWS/Azure/GCP)" },
  { type: "binary-re", label: "Binary RE Worker", defaultModel: "claude-opus-5-6", desc: "Binary reverse engineering and analysis" },
];

const AVAILABLE_MODELS = [
  { group: "Anthropic", models: ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5", "claude-fable-5-2"] },
  { group: "OpenAI", models: ["gpt-4o", "gpt-4o-mini", "o3", "o4-mini"] },
  { group: "Google", models: ["gemini-2.5-pro", "gemini-2.5-flash"] },
  { group: "DeepSeek", models: ["deepseek-r1", "deepseek-v3"] },
  { group: "Local", models: ["ollama/llama3.3", "ollama/codestral", "ollama/qwen3"] },
];

export default function WorkerModelsPage() {
  const [config, setConfig] = React.useState(
    WORKER_TYPES.reduce((acc, w) => ({ ...acc, [w.type]: w.defaultModel }), {} as Record<string, string>)
  );

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t("Worker Model Configuration")}</h1>
          <p className="text-muted-foreground">{t("Assign AI models to each worker type for optimal performance")}</p>
        </div>
        <Button>
          <SaveIcon className="mr-2 h-4 w-4" /> {t("Save Configuration")}
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {WORKER_TYPES.map((wt) => (
          <Card key={wt.type}>
            <CardHeader className="pb-3">
              <div className="flex items-center gap-2">
                <BrainIcon className="h-5 w-5 text-primary" />
                <CardTitle className="text-sm">{wt.label}</CardTitle>
              </div>
              <CardDescription>{wt.desc}</CardDescription>
            </CardHeader>
            <CardContent>
              <Select value={config[wt.type]} onValueChange={(v) => setConfig({ ...config, [wt.type]: v })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {AVAILABLE_MODELS.map((group) => (
                    <React.Fragment key={group.group}>
                      <div className="px-2 py-1.5 text-xs font-semibold text-muted-foreground">{group.group}</div>
                      {group.models.map((m) => (
                        <SelectItem key={m} value={m}>{m}</SelectItem>
                      ))}
                    </React.Fragment>
                  ))}
                </SelectContent>
              </Select>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
