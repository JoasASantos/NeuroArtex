"use client";

import * as React from "react";

import {
  BrainIcon,
  CheckIcon,
  GlobeIcon,
  MonitorIcon,
  RotateCcwIcon,
  SaveIcon,
  SearchIcon,
  SettingsIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  SwordsIcon,
  TargetIcon,
  WrenchIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";

interface ToggleProps {
  label: string;
  description?: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}

function Toggle({ label, description, checked, onChange }: ToggleProps) {
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <div className="flex-1">
        <div className="font-medium text-sm">{label}</div>
        {description && (
          <div className="text-muted-foreground text-xs">{description}</div>
        )}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${checked ? "bg-primary" : "bg-muted"}`}
      >
        <span
          className={`pointer-events-none inline-block h-5 w-5 rounded-full bg-background shadow-lg transition-transform ${checked ? "translate-x-5" : "translate-x-0"}`}
        />
      </button>
    </div>
  );
}

interface SelectFieldProps {
  label: string;
  value: string;
  options: string[];
  onChange: (v: string) => void;
}

function SelectField({ label, value, options, onChange }: SelectFieldProps) {
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <span className="font-medium text-sm">{label}</span>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="rounded-md border bg-background px-3 py-1.5 text-sm"
      >
        {options.map((o) => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
      </select>
    </div>
  );
}

const GATE_TYPES = [
  {
    id: "false_positive",
    name: "False Positive Detection",
    desc: "Validate findings aren't false positives before reporting",
  },
  {
    id: "exploit_verify",
    name: "Exploit Verification",
    desc: "Confirm exploits work before marking as confirmed",
  },
  {
    id: "severity_confirm",
    name: "Severity Confirmation",
    desc: "Cross-validate CVSS severity with multiple agents",
  },
  {
    id: "path_discovery",
    name: "Path Discovery",
    desc: "Discover new attack paths from confirmed findings",
  },
  {
    id: "scope_check",
    name: "Scope Check",
    desc: "Ensure actions stay within engagement scope",
  },
  {
    id: "compliance_check",
    name: "Compliance Check",
    desc: "Verify compliance with engagement rules of engagement",
  },
];

const TOOLS = [
  { id: "radare2", name: "Radare2", installed: true },
  { id: "frida", name: "Frida", installed: true },
  { id: "playwright", name: "Playwright", installed: true },
  { id: "adb", name: "ADB", installed: true },
  { id: "nmap", name: "Nmap / Masscan", installed: true },
  { id: "mobsf", name: "MobSF", installed: false },
  { id: "ida", name: "IDA Pro", installed: false },
  { id: "ghidra", name: "Ghidra", installed: true },
];

const KILL_CHAIN_PHASES = [
  "Reconnaissance",
  "Weaponization",
  "Delivery",
  "Exploitation",
  "Installation",
  "C2",
  "Actions",
  "Cleanup",
];

function PlusIcon(props: React.SVGProps<SVGSVGElement>) {
  return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>;
}

export default function EngagementSettingsPage() {
  const [gates, setGates] = React.useState<Record<string, boolean>>(() =>
    Object.fromEntries(GATE_TYPES.map((g) => [g.id, true])),
  );
  const [gateVotes, setGateVotes] = React.useState<Record<string, number>>(
    () => Object.fromEntries(GATE_TYPES.map((g) => [g.id, 2])),
  );

  const [votingEnabled, setVotingEnabled] = React.useState(true);
  const [votingStrategy, setVotingStrategy] = React.useState("Majority");
  const [minVoters, setMinVoters] = React.useState("3");

  const [killChainEnabled, setKillChainEnabled] = React.useState(true);
  const [killChainStrategy, setKillChainStrategy] = React.useState("Balanced");
  const [enabledPhases, setEnabledPhases] = React.useState<
    Record<string, boolean>
  >(() => Object.fromEntries(KILL_CHAIN_PHASES.map((p) => [p, true])));

  const [tools, setTools] = React.useState<Record<string, boolean>>(() =>
    Object.fromEntries(TOOLS.map((tl) => [tl.id, tl.installed])),
  );

  const [persistentMemory, setPersistentMemory] = React.useState(true);
  const [sharedMemory, setSharedMemory] = React.useState(true);
  const [selfLearning, setSelfLearning] = React.useState(true);
  const [retentionDays, setRetentionDays] = React.useState(90);

  const [routingEnabled, setRoutingEnabled] = React.useState(true);
  const [routingStrategy, setRoutingStrategy] =
    React.useState("capability_matched");
  const [fallbackEnabled, setFallbackEnabled] = React.useState(true);

  const [playwrightEnabled, setPlaywrightEnabled] = React.useState(true);
  const [devtoolsEnabled, setDevtoolsEnabled] = React.useState(true);
  const [headless, setHeadless] = React.useState(true);

  const [saved, setSaved] = React.useState(false);

  function handleSave() {
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  function toggleGate(id: string) {
    setGates((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  function togglePhase(phase: string) {
    setEnabledPhases((prev) => ({ ...prev, [phase]: !prev[phase] }));
  }

  const [engOpen, setEngOpen] = React.useState(false);
  const [newEng, setNewEng] = React.useState({ name: "", target: "", scope: "", roe: "" });

  function toggleTool(id: string) {
    setTools((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">
            {t("Engagement Settings")}
          </h1>
          <p className="text-muted-foreground">
            {t("Configure features, validation gates, and tools for engagements")}
          </p>
        </div>
        <div className="flex gap-2">
          <Dialog open={engOpen} onOpenChange={setEngOpen}>
            <DialogTrigger asChild>
              <Button variant="outline" size="sm"><PlusIcon className="mr-1 h-4 w-4" />{t("New Engagement")}</Button>
            </DialogTrigger>
            <DialogContent className="sm:max-w-md">
              <DialogHeader><DialogTitle>{t("New Engagement")}</DialogTitle></DialogHeader>
              <div className="grid gap-4 py-4">
                <div className="grid gap-2"><Label>{t("Engagement Name")}</Label><Input placeholder="Acme Corp Pentest Q1" value={newEng.name} onChange={(e) => setNewEng({ ...newEng, name: e.target.value })} /></div>
                <div className="grid gap-2"><Label>{t("Target")}</Label><Input placeholder="*.acme.com, 10.0.0.0/8" value={newEng.target} onChange={(e) => setNewEng({ ...newEng, target: e.target.value })} /></div>
                <div className="grid gap-2"><Label>{t("Scope Definition")}</Label><Textarea placeholder="In scope: web, API, mobile&#10;Out of scope: production DB" value={newEng.scope} onChange={(e) => setNewEng({ ...newEng, scope: e.target.value })} /></div>
                <div className="grid gap-2"><Label>{t("Rules of Engagement")}</Label><Textarea placeholder="No DoS, no social engineering, working hours only..." value={newEng.roe} onChange={(e) => setNewEng({ ...newEng, roe: e.target.value })} /></div>
                <Button onClick={() => { console.log("New engagement:", newEng); setEngOpen(false); setNewEng({ name: "", target: "", scope: "", roe: "" }); }}>{t("Create Engagement")}</Button>
              </div>
            </DialogContent>
          </Dialog>
          <Button variant="outline" size="sm">
            <RotateCcwIcon className="mr-1 h-4 w-4" /> {t("Reset to Defaults")}
          </Button>
          <Button size="sm" onClick={handleSave}>
            {saved ? (
              <CheckIcon className="mr-1 h-4 w-4" />
            ) : (
              <SaveIcon className="mr-1 h-4 w-4" />
            )}
            {saved ? t("Saved!") : t("Save Configuration")}
          </Button>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Validation Gates */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldCheckIcon className="h-5 w-5 text-green-500" />
              <CardTitle className="text-base">
                {t("Validation Gates")}
              </CardTitle>
            </div>
            <CardDescription>
              {t("Control which validation gates are active during engagements")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-1">
            {GATE_TYPES.map((gate) => (
              <div key={gate.id} className="flex items-center gap-3">
                <div className="flex-1">
                  <Toggle
                    label={gate.name}
                    description={gate.desc}
                    checked={gates[gate.id]}
                    onChange={() => toggleGate(gate.id)}
                  />
                </div>
                {gates[gate.id] && (
                  <select
                    value={gateVotes[gate.id]}
                    onChange={(e) =>
                      setGateVotes((prev) => ({
                        ...prev,
                        [gate.id]: Number(e.target.value),
                      }))
                    }
                    className="rounded border bg-background px-2 py-1 text-xs"
                  >
                    {[1, 2, 3, 4, 5].map((n) => (
                      <option key={n} value={n}>
                        {n} vote{n > 1 ? "s" : ""}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            ))}
          </CardContent>
        </Card>

        {/* Multi-Agent Voting */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <SwordsIcon className="h-5 w-5 text-purple-500" />
              <CardTitle className="text-base">
                {t("Multi-Agent Voting")}
              </CardTitle>
            </div>
            <CardDescription>
              {t("Configure consensus strategy for multi-agent validation")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <Toggle
              label={t("Enable Voting")}
              description={t("Require multiple agents to agree on findings")}
              checked={votingEnabled}
              onChange={setVotingEnabled}
            />
            {votingEnabled && (
              <>
                <SelectField
                  label={t("Strategy")}
                  value={votingStrategy}
                  options={["Majority", "Unanimous", "Weighted", "Quorum"]}
                  onChange={setVotingStrategy}
                />
                <SelectField
                  label={t("Minimum Voters")}
                  value={minVoters}
                  options={["2", "3", "4", "5"]}
                  onChange={setMinVoters}
                />
              </>
            )}
          </CardContent>
        </Card>

        {/* Kill Chain Planner */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <TargetIcon className="h-5 w-5 text-red-500" />
              <CardTitle className="text-base">
                {t("Kill Chain Planner")}
              </CardTitle>
            </div>
            <CardDescription>
              {t("Configure the cyber kill chain execution planner")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <Toggle
              label={t("Enable Kill Chain Planner")}
              description={t("Automated kill chain execution from recon to actions")}
              checked={killChainEnabled}
              onChange={setKillChainEnabled}
            />
            {killChainEnabled && (
              <>
                <SelectField
                  label={t("Strategy")}
                  value={killChainStrategy}
                  options={["Aggressive", "Stealth", "Balanced"]}
                  onChange={setKillChainStrategy}
                />
                <div className="pt-2">
                  <div className="mb-2 font-medium text-sm">
                    {t("Enabled Phases")}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {KILL_CHAIN_PHASES.map((phase) => (
                      <button
                        key={phase}
                        type="button"
                        onClick={() => togglePhase(phase)}
                        className={`rounded-full border px-3 py-1 text-xs transition-colors ${
                          enabledPhases[phase]
                            ? "border-primary bg-primary/10 text-primary"
                            : "border-muted text-muted-foreground"
                        }`}
                      >
                        {phase}
                      </button>
                    ))}
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>

        {/* Tool Integration */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <WrenchIcon className="h-5 w-5 text-blue-500" />
              <CardTitle className="text-base">
                {t("Tool Integration")}
              </CardTitle>
            </div>
            <CardDescription>
              {t("Enable or disable tools available during engagements")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-1">
            {TOOLS.map((tool) => (
              <div key={tool.id} className="flex items-center gap-2">
                <div className="flex-1">
                  <Toggle
                    label={tool.name}
                    checked={tools[tool.id]}
                    onChange={() => toggleTool(tool.id)}
                  />
                </div>
                <Badge
                  variant="outline"
                  className={
                    tool.installed
                      ? "text-green-600 dark:text-green-400"
                      : "text-muted-foreground"
                  }
                >
                  {tool.installed ? "installed" : "not found"}
                </Badge>
              </div>
            ))}
          </CardContent>
        </Card>

        {/* Memory & Learning */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <BrainIcon className="h-5 w-5 text-cyan-500" />
              <CardTitle className="text-base">
                {t("Memory & Learning")}
              </CardTitle>
            </div>
            <CardDescription>
              {t("Configure persistent memory, shared context, and self-learning")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <Toggle
              label={t("Persistent Memory")}
              description={t("Store engagement context in PostgreSQL for resume")}
              checked={persistentMemory}
              onChange={setPersistentMemory}
            />
            <Toggle
              label={t("Shared Memory")}
              description={t("Share context between workers during engagement")}
              checked={sharedMemory}
              onChange={setSharedMemory}
            />
            <Toggle
              label={t("Self-Learning")}
              description={t("Learn from past engagements to improve future results")}
              checked={selfLearning}
              onChange={setSelfLearning}
            />
            <div className="flex items-center justify-between pt-2">
              <span className="font-medium text-sm">
                {t("Retention")} ({retentionDays} {t("days")})
              </span>
              <input
                type="range"
                min={7}
                max={365}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value))}
                className="w-40"
              />
            </div>
          </CardContent>
        </Card>

        {/* Model Routing */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <SearchIcon className="h-5 w-5 text-orange-500" />
              <CardTitle className="text-base">
                {t("Model Routing")}
              </CardTitle>
            </div>
            <CardDescription>
              {t("Configure AI model routing and fallback behavior")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            <Toggle
              label={t("Enable Routing")}
              description={t("Route tasks to best-fit models")}
              checked={routingEnabled}
              onChange={setRoutingEnabled}
            />
            {routingEnabled && (
              <SelectField
                label={t("Default Strategy")}
                value={routingStrategy}
                options={[
                  "round_robin",
                  "least_loaded",
                  "cost_optimized",
                  "capability_matched",
                  "latency_optimized",
                ]}
                onChange={setRoutingStrategy}
              />
            )}
            <Toggle
              label={t("Enable Fallback")}
              description={t("Fallback to alternative models on failure")}
              checked={fallbackEnabled}
              onChange={setFallbackEnabled}
            />
          </CardContent>
        </Card>

        {/* Browser Automation */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <div className="flex items-center gap-2">
              <GlobeIcon className="h-5 w-5 text-indigo-500" />
              <CardTitle className="text-base">
                {t("Browser Automation")}
              </CardTitle>
            </div>
            <CardDescription>
              {t("Configure Playwright and DevTools integration")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid gap-4 sm:grid-cols-3">
              <Toggle
                label={t("Playwright")}
                description={t("Browser automation engine")}
                checked={playwrightEnabled}
                onChange={setPlaywrightEnabled}
              />
              <Toggle
                label={t("DevTools Protocol")}
                description={t("Chrome DevTools integration")}
                checked={devtoolsEnabled}
                onChange={setDevtoolsEnabled}
              />
              <Toggle
                label={t("Headless Mode")}
                description={t("Run browsers without GUI")}
                checked={headless}
                onChange={setHeadless}
              />
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
