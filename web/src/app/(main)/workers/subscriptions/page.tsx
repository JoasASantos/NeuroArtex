"use client";

import * as React from "react";

import { CheckIcon, KeyIcon, PlusIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

const PROVIDERS = [
  {
    id: "claude-code",
    name: "Claude Code",
    desc: "Anthropic Claude Code CLI — integrated MCP server for direct NeuroArtex control",
    icon: "🧠",
    connected: false,
  },
  {
    id: "opencode",
    name: "OpenCode",
    desc: "Open-source AI coding agent with MCP support",
    icon: "💻",
    connected: false,
  },
  {
    id: "codex",
    name: "OpenAI Codex CLI",
    desc: "OpenAI Codex terminal agent with tool use",
    icon: "🤖",
    connected: false,
  },
  { id: "gemini-cli", name: "Gemini CLI", desc: "Google Gemini command-line agent", icon: "✨", connected: false },
  { id: "aider", name: "Aider", desc: "AI pair programmer in the terminal", icon: "🔧", connected: false },
  {
    id: "continue",
    name: "Continue.dev",
    desc: "Open-source AI code assistant for VS Code / JetBrains",
    icon: "▶️",
    connected: false,
  },
  { id: "cursor", name: "Cursor", desc: "AI-first code editor with integrated agents", icon: "📝", connected: false },
  { id: "windsurf", name: "Windsurf", desc: "Codeium's AI IDE with Cascade agent", icon: "🏄", connected: false },
];

export default function SubscriptionsPage() {
  const [providers, _setProviders] = React.useState(PROVIDERS);
  const [subOpen, setSubOpen] = React.useState(false);
  const [newSub, setNewSub] = React.useState({ provider: "", apiKey: "", models: "", baseUrl: "" });

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Agent Subscriptions")}</h1>
          <p className="text-muted-foreground">
            {t("Connect NeuroArtex to external AI agents via MCP and API integrations")}
          </p>
        </div>
        <Dialog open={subOpen} onOpenChange={setSubOpen}>
          <DialogTrigger asChild>
            <Button><PlusIcon className="mr-2 h-4 w-4" />{t("Add Subscription")}</Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{t("Add API Subscription")}</DialogTitle></DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="grid gap-2"><Label>{t("Provider")}</Label>
                <Select value={newSub.provider} onValueChange={(v) => setNewSub({ ...newSub, provider: v })}>
                  <SelectTrigger><SelectValue placeholder={t("Select provider...")} /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="anthropic">Anthropic (Claude)</SelectItem>
                    <SelectItem value="openai">OpenAI (GPT)</SelectItem>
                    <SelectItem value="google">Google (Gemini)</SelectItem>
                    <SelectItem value="deepseek">DeepSeek</SelectItem>
                    <SelectItem value="groq">Groq</SelectItem>
                    <SelectItem value="ollama">Ollama (Local)</SelectItem>
                    <SelectItem value="custom">Custom / LiteLLM</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-2"><Label>{t("API Key")}</Label><Input type="password" placeholder="sk-..." value={newSub.apiKey} onChange={(e) => setNewSub({ ...newSub, apiKey: e.target.value })} /></div>
              <div className="grid gap-2"><Label>{t("Models (comma-separated)")}</Label><Input placeholder="claude-sonnet-5-6, claude-haiku-5-5" value={newSub.models} onChange={(e) => setNewSub({ ...newSub, models: e.target.value })} /></div>
              <div className="grid gap-2"><Label>{t("Base URL (optional)")}</Label><Input placeholder="https://api.anthropic.com" value={newSub.baseUrl} onChange={(e) => setNewSub({ ...newSub, baseUrl: e.target.value })} /></div>
              <Button onClick={() => { console.log("Add subscription:", newSub); setSubOpen(false); setNewSub({ provider: "", apiKey: "", models: "", baseUrl: "" }); }}>{t("Add Subscription")}</Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("MCP Server Configuration")}</CardTitle>
          <CardDescription>
            {t("NeuroArtex exposes an MCP server that any compatible agent can connect to")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="rounded-lg border bg-muted/50 p-4 font-mono text-sm">
            <p className="text-muted-foreground"># Add to your agent's MCP config:</p>
            <p>{`{`}</p>
            <p>{`  "mcpServers": {`}</p>
            <p>{`    "neuroartex": {`}</p>
            <p>{`      "command": "neuroartex-mcp",`}</p>
            <p>{`      "args": ["--host", "127.0.0.1", "--port", "9120"]`}</p>
            <p>{`    }`}</p>
            <p>{`  }`}</p>
            <p>{`}`}</p>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        {providers.map((p) => (
          <Card key={p.id}>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2 text-sm">
                  <span className="text-lg">{p.icon}</span>
                  {p.name}
                </CardTitle>
                {p.connected ? (
                  <Badge>
                    <CheckIcon className="mr-1 h-3 w-3" /> {t("Connected")}
                  </Badge>
                ) : (
                  <Badge variant="outline">{t("Available")}</Badge>
                )}
              </div>
            </CardHeader>
            <CardContent>
              <p className="mb-3 text-muted-foreground text-xs">{p.desc}</p>
              <Button variant="outline" size="sm" className="w-full">
                <KeyIcon className="mr-2 h-3 w-3" />
                {p.connected ? t("Configure") : t("Connect")}
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
