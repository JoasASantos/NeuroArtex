"use client";

import * as React from "react";

import {
  BrainIcon,
  CloudIcon,
  GlobeIcon,
  LayersIcon,
  NetworkIcon,
  RefreshCcwIcon,
  RocketIcon,
  SaveIcon,
  ServerIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  TargetIcon,
  ZapIcon,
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
import { t } from "@/i18n";

type DeepMode = "quick" | "standard" | "deep" | "exhaustive" | "custom";
type StrategyType = "web" | "api" | "network" | "mobile" | "ad" | "cloud";

interface ModeOption {
  mode: DeepMode;
  label: string;
  rounds: number;
  description: string;
  tokenEstimate: string;
}

const MODE_OPTIONS: ModeOption[] = [
  { mode: "quick", label: "Quick", rounds: 1, description: "Single pass, no iteration. Fastest but least thorough.", tokenEstimate: "~50K" },
  { mode: "standard", label: "Standard", rounds: 2, description: "Two rounds with basic memory. Good for simple targets.", tokenEstimate: "~100K" },
  { mode: "deep", label: "Deep", rounds: 5, description: "Five rounds with full memory + path discovery. Recommended default.", tokenEstimate: "~500K" },
  { mode: "exhaustive", label: "Exhaustive", rounds: 10, description: "Ten rounds, tries everything. Maximum coverage but high token cost.", tokenEstimate: "~2M" },
  { mode: "custom", label: "Custom", rounds: 0, description: "Set your own round count and configuration.", tokenEstimate: "varies" },
];

interface StrategyRound {
  round: number;
  focus: string;
  techniques: string[];
  description: string;
}

interface StrategyOption {
  type: StrategyType;
  label: string;
  icon: React.ElementType;
  rounds: StrategyRound[];
}

const STRATEGIES: StrategyOption[] = [
  {
    type: "web", label: "Web Application", icon: GlobeIcon,
    rounds: [
      { round: 1, focus: "Reconnaissance", techniques: ["crawl", "tech_fingerprint", "endpoint_discovery", "waf_detection"], description: "Map attack surface" },
      { round: 2, focus: "Vulnerability Scanning", techniques: ["xss_test", "sqli_test", "ssrf_test", "cors_check"], description: "Test for common vulns" },
      { round: 3, focus: "Exploitation", techniques: ["exploit_verify", "chain_vulns", "auth_bypass"], description: "Exploit confirmed vulns" },
      { round: 4, focus: "Deep Dive", techniques: ["business_logic", "race_condition", "jwt_abuse"], description: "Complex vulns scanners miss" },
      { round: 5, focus: "Verification", techniques: ["reverify_all", "false_positive_check", "impact_assessment"], description: "Verify and assess" },
    ],
  },
  {
    type: "api", label: "API", icon: ServerIcon,
    rounds: [
      { round: 1, focus: "Discovery", techniques: ["endpoint_enum", "method_enum", "auth_discovery"], description: "Discover API surface" },
      { round: 2, focus: "Auth Testing", techniques: ["jwt_test", "oauth_test", "broken_auth", "idor"], description: "Test auth mechanisms" },
      { round: 3, focus: "Injection", techniques: ["sqli", "nosqli", "graphql_injection", "ssrf"], description: "Test injection points" },
      { round: 4, focus: "Business Logic", techniques: ["mass_assignment", "race_condition", "data_exposure"], description: "Logic flaws" },
      { round: 5, focus: "Verification", techniques: ["reverify", "false_positive_check"], description: "Verify findings" },
    ],
  },
  {
    type: "network", label: "Network", icon: NetworkIcon,
    rounds: [
      { round: 1, focus: "Discovery", techniques: ["host_discovery", "port_scan", "honeypot_check"], description: "Discover hosts, filter decoys" },
      { round: 2, focus: "Enumeration", techniques: ["smb_enum", "dns_enum", "snmp_enum"], description: "Deep service enumeration" },
      { round: 3, focus: "Vuln Assessment", techniques: ["vuln_scan", "default_creds", "ssl_audit"], description: "Known vulns + misconfigs" },
      { round: 4, focus: "Exploitation", techniques: ["exploit_service", "credential_attack", "pivot"], description: "Exploit and move laterally" },
      { round: 5, focus: "Post-Exploitation", techniques: ["privilege_escalation", "persistence"], description: "Privesc and persistence" },
    ],
  },
  {
    type: "mobile", label: "Mobile", icon: SmartphoneIcon,
    rounds: [
      { round: 1, focus: "Static Analysis", techniques: ["decompile", "string_extraction", "binary_analysis"], description: "Decompile and extract" },
      { round: 2, focus: "Dynamic Analysis", techniques: ["ssl_pinning_bypass", "root_bypass", "function_hook"], description: "Hook and intercept" },
      { round: 3, focus: "API Testing", techniques: ["api_fuzz", "auth_test", "injection_test"], description: "Test intercepted APIs" },
      { round: 4, focus: "Data Security", techniques: ["storage_audit", "keychain_dump", "backup_analysis"], description: "Data leakage checks" },
      { round: 5, focus: "Advanced", techniques: ["binary_exploit", "crypto_analysis"], description: "Binary exploitation" },
    ],
  },
  {
    type: "ad", label: "Active Directory", icon: ShieldCheckIcon,
    rounds: [
      { round: 1, focus: "Enumeration", techniques: ["bloodhound", "user_enum", "acl_enum"], description: "Map AD structure" },
      { round: 2, focus: "Credential Attacks", techniques: ["kerberoasting", "asreproasting", "password_spray"], description: "Attack authentication" },
      { round: 3, focus: "Privilege Escalation", techniques: ["acl_abuse", "delegation_abuse", "certificate_abuse"], description: "Escalate through misconfigs" },
      { round: 4, focus: "Lateral Movement", techniques: ["pass_the_hash", "psexec", "wmi_exec"], description: "Move through network" },
      { round: 5, focus: "Domain Dominance", techniques: ["dcsync", "golden_ticket"], description: "Full domain compromise" },
    ],
  },
  {
    type: "cloud", label: "Cloud (AWS/Azure/GCP)", icon: CloudIcon,
    rounds: [
      { round: 1, focus: "Cloud Recon", techniques: ["bucket_enum", "metadata_service", "subdomain_takeover"], description: "Cloud-specific recon" },
      { round: 2, focus: "IAM Testing", techniques: ["iam_enum", "role_assumption", "privilege_escalation"], description: "Test IAM policies" },
      { round: 3, focus: "Service Exploitation", techniques: ["lambda_abuse", "container_escape", "ssrf_to_metadata"], description: "Exploit cloud services" },
      { round: 4, focus: "Data Access", techniques: ["database_access", "secret_extraction"], description: "Access cloud data" },
      { round: 5, focus: "Persistence", techniques: ["backdoor_lambda", "iam_persistence"], description: "Test persistence" },
    ],
  },
];

function ModeSelector({ selected, onSelect }: { selected: DeepMode; onSelect: (m: DeepMode) => void }) {
  return (
    <div className="grid grid-cols-5 gap-2">
      {MODE_OPTIONS.map((opt) => (
        <button
          key={opt.mode}
          type="button"
          onClick={() => onSelect(opt.mode)}
          className={`rounded-lg border-2 p-3 text-left transition-all ${selected === opt.mode ? "border-primary bg-primary/10" : "border-border hover:border-primary/50"}`}
        >
          <div className="font-medium text-sm">{opt.label}</div>
          {opt.mode !== "custom" && (
            <div className="text-muted-foreground text-xs">{opt.rounds} {t("rounds")}</div>
          )}
          <div className="mt-1 text-muted-foreground text-xs">{opt.tokenEstimate} {t("tokens")}</div>
        </button>
      ))}
    </div>
  );
}

interface ToggleRowProps {
  label: string;
  description?: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}

function ToggleRow({ label, description, checked, onChange }: ToggleRowProps) {
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <div className="flex-1">
        <div className="font-medium text-sm">{label}</div>
        {description && <div className="text-muted-foreground text-xs">{description}</div>}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${checked ? "bg-primary" : "bg-muted"}`}
      >
        <span className={`pointer-events-none inline-block h-5 w-5 rounded-full bg-background shadow-lg transition-transform ${checked ? "translate-x-5" : "translate-x-0"}`} />
      </button>
    </div>
  );
}

export default function DeepModePage() {
  const [mode, setMode] = React.useState<DeepMode>("deep");
  const [customRounds, setCustomRounds] = React.useState(5);
  const [strategy, setStrategy] = React.useState<StrategyType>("web");
  const [useMemory, setUseMemory] = React.useState(true);
  const [useSharedMemory, setUseSharedMemory] = React.useState(true);
  const [exploreNewPaths, setExploreNewPaths] = React.useState(true);
  const [avoidRepeats, setAvoidRepeats] = React.useState(true);
  const [prioritizeNovel, setPrioritizeNovel] = React.useState(true);
  const [minConfidence, setMinConfidence] = React.useState(30);
  const [tokenBudget, setTokenBudget] = React.useState(100000);
  const [timeoutMinutes, setTimeoutMinutes] = React.useState(10);

  const activeMode = MODE_OPTIONS.find((m) => m.mode === mode);
  const activeStrategy = STRATEGIES.find((s) => s.type === strategy);

  function getRoundCount(): number {
    if (mode === "custom") return customRounds;
    return activeMode?.rounds ?? 5;
  }

  function getEstimatedTokens(): string {
    const rounds = getRoundCount();
    const total = rounds * tokenBudget;
    if (total >= 1000000) return `~${(total / 1000000).toFixed(1)}M`;
    return `~${(total / 1000).toFixed(0)}K`;
  }

  function handleReset() {
    setMode("deep");
    setCustomRounds(5);
    setStrategy("web");
    setUseMemory(true);
    setUseSharedMemory(true);
    setExploreNewPaths(true);
    setAvoidRepeats(true);
    setPrioritizeNovel(true);
    setMinConfidence(30);
    setTokenBudget(100000);
    setTimeoutMinutes(10);
  }

  return (
    <div className="container mx-auto max-w-4xl space-y-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Deep Execution Mode")}</h1>
          <p className="text-muted-foreground">
            {t("Configure iterative deep testing that continues through multiple rounds, using memory to avoid repeats and discover new attack paths. Deep mode uses more tokens but provides thorough coverage.")}
          </p>
        </div>
        <Badge variant="outline" className="gap-1">
          <LayersIcon className="h-3 w-3" />
          {t("Optional Feature")}
        </Badge>
      </div>

      {/* Mode Selection */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <RocketIcon className="h-5 w-5" />
            {t("Execution Mode")}
          </CardTitle>
          <CardDescription>{t("Choose how deep the engine iterates. More rounds = more coverage but higher token cost.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <ModeSelector selected={mode} onSelect={setMode} />
          {activeMode && <p className="text-muted-foreground text-sm">{activeMode.description}</p>}
          {mode === "custom" && (
            <div className="flex items-center gap-4">
              <label className="font-medium text-sm">{t("Custom Rounds")}:</label>
              <input
                type="range"
                min={1}
                max={20}
                value={customRounds}
                onChange={(e) => setCustomRounds(Number(e.target.value))}
                className="flex-1"
              />
              <span className="w-8 text-center font-mono text-sm">{customRounds}</span>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Strategy Selection */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <TargetIcon className="h-5 w-5" />
            {t("Testing Strategy")}
          </CardTitle>
          <CardDescription>{t("Select a strategy based on your target type. Each strategy defines what techniques to use in each round.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-3 gap-2">
            {STRATEGIES.map((s) => {
              const Icon = s.icon;
              return (
                <button
                  key={s.type}
                  type="button"
                  onClick={() => setStrategy(s.type)}
                  className={`flex items-center gap-2 rounded-lg border-2 p-3 transition-all ${strategy === s.type ? "border-primary bg-primary/10" : "border-border hover:border-primary/50"}`}
                >
                  <Icon className="h-4 w-4" />
                  <span className="font-medium text-sm">{s.label}</span>
                </button>
              );
            })}
          </div>

          {/* Round Preview */}
          {activeStrategy && (
            <div className="space-y-2">
              <h4 className="font-medium text-sm">{t("Round Plan Preview")}:</h4>
              <div className="space-y-1">
                {activeStrategy.rounds.slice(0, getRoundCount()).map((round) => (
                  <div key={round.round} className="flex items-start gap-3 rounded-md border p-2">
                    <Badge variant="outline" className="mt-0.5 shrink-0">R{round.round}</Badge>
                    <div className="min-w-0 flex-1">
                      <div className="font-medium text-sm">{round.focus}</div>
                      <div className="text-muted-foreground text-xs">{round.description}</div>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {round.techniques.map((tech) => (
                          <Badge key={tech} variant="secondary" className="text-xs">{tech}</Badge>
                        ))}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Memory & Intelligence */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <BrainIcon className="h-5 w-5" />
            {t("Memory & Intelligence")}
          </CardTitle>
          <CardDescription>{t("Control how the engine uses memory to optimize testing across rounds and engagements.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-1">
          <ToggleRow label={t("Use Persistent Memory")} description={t("Consult past findings from previous engagements on the same target")} checked={useMemory} onChange={setUseMemory} />
          <ToggleRow label={t("Shared Memory")} description={t("Share findings between workers in real-time for coordinated testing")} checked={useSharedMemory} onChange={setUseSharedMemory} />
          <ToggleRow label={t("Explore New Paths")} description={t("Automatically derive new attack paths from discoveries")} checked={exploreNewPaths} onChange={setExploreNewPaths} />
          <ToggleRow label={t("Avoid Repeats")} description={t("Skip techniques already tested on this target")} checked={avoidRepeats} onChange={setAvoidRepeats} />
          <ToggleRow label={t("Prioritize Novel")} description={t("Prefer unexplored paths over well-known techniques")} checked={prioritizeNovel} onChange={setPrioritizeNovel} />
          <div className="flex items-center justify-between gap-4 py-2">
            <div className="flex-1">
              <div className="font-medium text-sm">{t("Minimum Confidence")}</div>
              <div className="text-muted-foreground text-xs">{t("Only pursue paths with confidence above this threshold")}</div>
            </div>
            <div className="flex items-center gap-2">
              <input type="range" min={0} max={100} value={minConfidence} onChange={(e) => setMinConfidence(Number(e.target.value))} className="w-24" />
              <span className="w-10 text-right font-mono text-sm">{minConfidence}%</span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Resource Limits */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ZapIcon className="h-5 w-5" />
            {t("Resource Limits")}
          </CardTitle>
          <CardDescription>{t("Set token budget and timeout per round to control costs.")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="font-medium text-sm">{t("Token Budget per Round")}</div>
              <div className="text-muted-foreground text-xs">{t("Maximum tokens each round can consume")}</div>
            </div>
            <div className="flex items-center gap-2">
              <input type="range" min={10000} max={500000} step={10000} value={tokenBudget} onChange={(e) => setTokenBudget(Number(e.target.value))} className="w-32" />
              <span className="w-16 text-right font-mono text-sm">{(tokenBudget / 1000).toFixed(0)}K</span>
            </div>
          </div>
          <div className="flex items-center justify-between gap-4">
            <div>
              <div className="font-medium text-sm">{t("Timeout per Round")}</div>
              <div className="text-muted-foreground text-xs">{t("Maximum time per round before moving on")}</div>
            </div>
            <select
              value={timeoutMinutes}
              onChange={(e) => setTimeoutMinutes(Number(e.target.value))}
              className="rounded-md border bg-background px-3 py-1 text-sm"
            >
              <option value={5}>5 min</option>
              <option value={10}>10 min</option>
              <option value={15}>15 min</option>
              <option value={30}>30 min</option>
              <option value={60}>60 min</option>
            </select>
          </div>
        </CardContent>
      </Card>

      {/* Summary */}
      <Card className="border-primary/50 bg-primary/5">
        <CardContent className="flex items-center justify-between p-4">
          <div className="flex items-center gap-6">
            <div>
              <div className="text-muted-foreground text-xs">{t("Rounds")}</div>
              <div className="font-bold text-lg">{getRoundCount()}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">{t("Est. Tokens")}</div>
              <div className="font-bold text-lg">{getEstimatedTokens()}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">{t("Strategy")}</div>
              <div className="font-bold text-lg">{activeStrategy?.label}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">{t("Max Time")}</div>
              <div className="font-bold text-lg">{getRoundCount() * timeoutMinutes}m</div>
            </div>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={handleReset}>
              <RefreshCcwIcon className="mr-2 h-4 w-4" />
              {t("Reset")}
            </Button>
            <Button>
              <SaveIcon className="mr-2 h-4 w-4" />
              {t("Save Configuration")}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
