"use client";

import * as React from "react";

import {
  ActivityIcon,
  ArrowDownIcon,
  ArrowUpIcon,
  BrainIcon,
  CheckCircleIcon,
  GripVerticalIcon,
  SaveIcon,
  ServerIcon,
  SettingsIcon,
  XCircleIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

type TabKey = "workers" | "providers" | "routing";

const WORKER_TYPES = [
  {
    type: "recon",
    label: "Recon Worker",
    desc: "Subdomain enumeration, port scanning, OSINT",
    defaults: ["claude-sonnet-5-6", "claude-haiku-5-5"],
  },
  {
    type: "exploit",
    label: "Exploit Worker",
    desc: "Vulnerability exploitation and payload generation",
    defaults: ["claude-opus-5-6", "claude-sonnet-5-6"],
  },
  {
    type: "c2",
    label: "C2 Worker",
    desc: "C2 framework operations and beacon management",
    defaults: ["claude-sonnet-5-6", "claude-opus-5-6"],
  },
  {
    type: "mobile",
    label: "Mobile Worker",
    desc: "Mobile app analysis and device instrumentation",
    defaults: ["claude-sonnet-5-6", "claude-opus-5-6"],
  },
  {
    type: "report",
    label: "Report Worker",
    desc: "Finding documentation and report generation",
    defaults: ["claude-sonnet-5-6", "claude-haiku-5-5"],
  },
  {
    type: "code-audit",
    label: "Code Audit Worker",
    desc: "Source code review and vulnerability detection",
    defaults: ["claude-opus-5-6", "claude-sonnet-5-6"],
  },
  {
    type: "cloud",
    label: "Cloud Worker",
    desc: "Cloud infrastructure assessment (AWS/Azure/GCP)",
    defaults: ["claude-sonnet-5-6", "claude-opus-5-6"],
  },
  {
    type: "binary-re",
    label: "Binary RE Worker",
    desc: "Binary reverse engineering and analysis",
    defaults: ["claude-opus-5-6", "claude-fable-5-2"],
  },
];

const ALL_MODELS = [
  { group: "Anthropic", models: ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5", "claude-fable-5-2"] },
  { group: "OpenAI", models: ["gpt-4o", "gpt-4o-mini", "o3", "o4-mini"] },
  { group: "Google", models: ["gemini-2.5-pro", "gemini-2.5-flash"] },
  { group: "DeepSeek", models: ["deepseek-r1", "deepseek-v3"] },
  { group: "Groq", models: ["groq/llama-3.3-70b", "groq/mixtral-8x7b"] },
  { group: "Together", models: ["together/llama-3.3-70b", "together/qwen-2.5-72b"] },
  { group: "Ollama", models: ["ollama/llama3.3", "ollama/codestral", "ollama/qwen3"] },
  { group: "vLLM", models: ["vllm/custom-model"] },
];

const _FLAT_MODELS = ALL_MODELS.flatMap((g) => g.models);

const ROUTING_STRATEGIES = [
  { value: "round-robin", label: "Round Robin", desc: "Distribute evenly across selected models" },
  { value: "least-loaded", label: "Least Loaded", desc: "Route to model with fewest active requests" },
  { value: "cost-optimized", label: "Cost Optimized", desc: "Prefer cheaper models, escalate for complex tasks" },
  { value: "capability-matched", label: "Capability Matched", desc: "Match task complexity to model capability" },
  { value: "latency-optimized", label: "Latency Optimized", desc: "Route to fastest-responding endpoint" },
];

interface ProviderConfig {
  name: string;
  baseUrl: string;
  apiKey: string;
  maxConcurrent: number;
  healthy: boolean;
  totalRequests: number;
  errors: number;
  avgLatency: number;
}

const PROVIDERS: ProviderConfig[] = [
  {
    name: "Anthropic",
    baseUrl: "https://api.anthropic.com",
    apiKey: "sk-ant-...••••",
    maxConcurrent: 50,
    healthy: true,
    totalRequests: 12847,
    errors: 23,
    avgLatency: 1240,
  },
  {
    name: "OpenAI",
    baseUrl: "https://api.openai.com",
    apiKey: "sk-...••••",
    maxConcurrent: 50,
    healthy: true,
    totalRequests: 5231,
    errors: 12,
    avgLatency: 890,
  },
  {
    name: "Google",
    baseUrl: "https://generativelanguage.googleapis.com",
    apiKey: "AIza...••••",
    maxConcurrent: 30,
    healthy: true,
    totalRequests: 1920,
    errors: 5,
    avgLatency: 1100,
  },
  {
    name: "DeepSeek",
    baseUrl: "https://api.deepseek.com",
    apiKey: "sk-...••••",
    maxConcurrent: 20,
    healthy: true,
    totalRequests: 823,
    errors: 2,
    avgLatency: 2100,
  },
  {
    name: "Ollama",
    baseUrl: "http://localhost:11434",
    apiKey: "",
    maxConcurrent: 4,
    healthy: false,
    totalRequests: 0,
    errors: 0,
    avgLatency: 0,
  },
  {
    name: "Groq",
    baseUrl: "https://api.groq.com",
    apiKey: "gsk-...••••",
    maxConcurrent: 30,
    healthy: true,
    totalRequests: 3421,
    errors: 8,
    avgLatency: 320,
  },
  {
    name: "Together",
    baseUrl: "https://api.together.xyz",
    apiKey: "tok-...••••",
    maxConcurrent: 20,
    healthy: true,
    totalRequests: 1104,
    errors: 3,
    avgLatency: 950,
  },
  {
    name: "vLLM",
    baseUrl: "http://localhost:8000",
    apiKey: "",
    maxConcurrent: 8,
    healthy: false,
    totalRequests: 0,
    errors: 0,
    avgLatency: 0,
  },
];

export default function WorkerModelsPage() {
  const [activeTab, setActiveTab] = React.useState<TabKey>("workers");

  const [selectedModels, setSelectedModels] = React.useState<Record<string, string[]>>(
    WORKER_TYPES.reduce((acc, w) => ({ ...acc, [w.type]: w.defaults }), {} as Record<string, string[]>),
  );

  const [routingStrategy, setRoutingStrategy] = React.useState<Record<string, string>>(
    WORKER_TYPES.reduce((acc, w) => ({ ...acc, [w.type]: "capability-matched" }), {} as Record<string, string>),
  );

  const toggleModel = (workerType: string, model: string) => {
    setSelectedModels((prev) => {
      const current = prev[workerType] || [];
      if (current.includes(model)) {
        if (current.length <= 1) return prev;
        return { ...prev, [workerType]: current.filter((m) => m !== model) };
      }
      return { ...prev, [workerType]: [...current, model] };
    });
  };

  const moveFallback = (workerType: string, index: number, direction: "up" | "down") => {
    setSelectedModels((prev) => {
      const arr = [...(prev[workerType] || [])];
      const newIndex = direction === "up" ? index - 1 : index + 1;
      if (newIndex < 0 || newIndex >= arr.length) return prev;
      [arr[index], arr[newIndex]] = [arr[newIndex], arr[index]];
      return { ...prev, [workerType]: arr };
    });
  };

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Model Configuration & Routing")}</h1>
          <p className="text-muted-foreground">
            {t("Multi-model selection, routing strategies, fallback chains, and provider management")}
          </p>
        </div>
        <Button>
          <SaveIcon className="mr-2 h-4 w-4" /> {t("Save Configuration")}
        </Button>
      </div>

      {/* Tabs */}
      <div className="flex w-fit gap-1 rounded-lg bg-muted p-1">
        {[
          { key: "workers" as TabKey, label: "Worker Models", icon: BrainIcon },
          { key: "routing" as TabKey, label: "Routing & Fallback", icon: ActivityIcon },
          { key: "providers" as TabKey, label: "Providers", icon: ServerIcon },
        ].map((tab) => (
          <button
            key={tab.key}
            onClick={() => setActiveTab(tab.key)}
            className={`flex items-center gap-1.5 rounded-md px-4 py-2 font-medium text-sm transition-colors ${activeTab === tab.key ? "bg-background shadow-sm" : "hover:bg-background/50"}`}
          >
            <tab.icon className="h-4 w-4" />
            {t(tab.label)}
          </button>
        ))}
      </div>

      {activeTab === "workers" && (
        <div className="grid gap-4 md:grid-cols-2">
          {WORKER_TYPES.map((wt) => (
            <Card key={wt.type}>
              <CardHeader className="pb-3">
                <div className="flex items-center gap-2">
                  <BrainIcon className="h-5 w-5 text-primary" />
                  <CardTitle className="text-sm">{wt.label}</CardTitle>
                  <Badge variant="secondary" className="text-[10px]">
                    {(selectedModels[wt.type] || []).length} {t("models")}
                  </Badge>
                </div>
                <CardDescription>{wt.desc}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {ALL_MODELS.map((group) => (
                  <div key={group.group}>
                    <div className="mb-1 font-semibold text-[10px] text-muted-foreground uppercase tracking-wider">
                      {group.group}
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {group.models.map((m) => {
                        const isSelected = (selectedModels[wt.type] || []).includes(m);
                        const idx = (selectedModels[wt.type] || []).indexOf(m);
                        return (
                          <button
                            key={m}
                            onClick={() => toggleModel(wt.type, m)}
                            className={`rounded border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                              isSelected
                                ? "border-primary bg-primary/10 text-primary"
                                : "border-border text-muted-foreground hover:border-primary/50"
                            }`}
                          >
                            {isSelected && <span className="mr-1 text-[9px]">#{idx + 1}</span>}
                            {m.split("/").pop()}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {activeTab === "routing" && (
        <div className="space-y-4">
          {WORKER_TYPES.map((wt) => {
            const models = selectedModels[wt.type] || [];
            return (
              <Card key={wt.type}>
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <BrainIcon className="h-4 w-4 text-primary" />
                      <CardTitle className="text-sm">{wt.label}</CardTitle>
                    </div>
                    <Select
                      value={routingStrategy[wt.type]}
                      onValueChange={(v) => setRoutingStrategy({ ...routingStrategy, [wt.type]: v })}
                    >
                      <SelectTrigger className="h-8 w-48 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {ROUTING_STRATEGIES.map((rs) => (
                          <SelectItem key={rs.value} value={rs.value}>
                            <div>
                              <div className="text-xs">{rs.label}</div>
                            </div>
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="mb-2 text-[10px] text-muted-foreground uppercase tracking-wider">
                    {t("Fallback Chain (top = primary)")}
                  </div>
                  <div className="space-y-1">
                    {models.map((model, idx) => (
                      <div key={model} className="flex items-center gap-2 rounded border px-3 py-1.5 text-sm">
                        <GripVerticalIcon className="h-3 w-3 text-muted-foreground" />
                        <Badge variant={idx === 0 ? "default" : "outline"} className="w-16 justify-center text-[10px]">
                          {idx === 0 ? "Primary" : `FB #${idx}`}
                        </Badge>
                        <span className="flex-1 font-mono text-xs">{model}</span>
                        <div className="flex gap-0.5">
                          <button
                            onClick={() => moveFallback(wt.type, idx, "up")}
                            disabled={idx === 0}
                            className="rounded p-0.5 hover:bg-muted disabled:opacity-30"
                          >
                            <ArrowUpIcon className="h-3 w-3" />
                          </button>
                          <button
                            onClick={() => moveFallback(wt.type, idx, "down")}
                            disabled={idx === models.length - 1}
                            className="rounded p-0.5 hover:bg-muted disabled:opacity-30"
                          >
                            <ArrowDownIcon className="h-3 w-3" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {activeTab === "providers" && (
        <div className="grid gap-4 md:grid-cols-2">
          {PROVIDERS.map((p) => (
            <Card key={p.name} className={!p.healthy ? "border-destructive/30" : ""}>
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <ServerIcon className="h-4 w-4 text-primary" />
                    <CardTitle className="text-sm">{p.name}</CardTitle>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {p.healthy ? (
                      <CheckCircleIcon className="h-4 w-4 text-green-500" />
                    ) : (
                      <XCircleIcon className="h-4 w-4 text-red-500" />
                    )}
                    <Badge variant={p.healthy ? "default" : "destructive"} className="text-[10px]">
                      {p.healthy ? t("Healthy") : t("Offline")}
                    </Badge>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div className="space-y-2">
                  <div className="flex justify-between text-xs">
                    <span className="text-muted-foreground">{t("Base URL")}</span>
                    <span className="font-mono text-[11px]">{p.baseUrl}</span>
                  </div>
                  <div className="flex justify-between text-xs">
                    <span className="text-muted-foreground">{t("API Key")}</span>
                    <span className="font-mono text-[11px]">{p.apiKey || t("(none)")}</span>
                  </div>
                  <div className="flex justify-between text-xs">
                    <span className="text-muted-foreground">{t("Max Concurrent")}</span>
                    <span>{p.maxConcurrent}</span>
                  </div>
                </div>

                {p.totalRequests > 0 && (
                  <div className="grid grid-cols-3 gap-2 border-t pt-2">
                    <div className="text-center">
                      <div className="font-bold text-lg">{p.totalRequests.toLocaleString()}</div>
                      <div className="text-[10px] text-muted-foreground">{t("Requests")}</div>
                    </div>
                    <div className="text-center">
                      <div className={`font-bold text-lg ${p.errors > 10 ? "text-red-500" : ""}`}>{p.errors}</div>
                      <div className="text-[10px] text-muted-foreground">{t("Errors")}</div>
                    </div>
                    <div className="text-center">
                      <div className="font-bold text-lg">
                        {p.avgLatency}
                        {t("ms")}
                      </div>
                      <div className="text-[10px] text-muted-foreground">{t("Avg Latency")}</div>
                    </div>
                  </div>
                )}

                <Button variant="outline" size="sm" className="w-full">
                  <SettingsIcon className="mr-1.5 h-3 w-3" /> {t("Configure")}
                </Button>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
