"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircleIcon,
  EyeOffIcon,
  ShieldOffIcon,
  SlidersHorizontalIcon,
  TargetIcon,
  XCircleIcon,
  ZapIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

interface EDRProfile {
  id: string;
  name: string;
  vendor: string;
  version: string;
  hookLevel: "kernel" | "user" | "both";
  difficulty: "low" | "medium" | "high" | "extreme";
}

interface TechniqueScore {
  technique: string;
  category: string;
  scores: Record<string, "effective" | "partial" | "blocked" | "unknown">;
}

const EDR_PROFILES: EDRProfile[] = [
  { id: "edr-1", name: "CrowdStrike Falcon", vendor: "CrowdStrike", version: "7.x", hookLevel: "both", difficulty: "extreme" },
  { id: "edr-2", name: "SentinelOne Singularity", vendor: "SentinelOne", version: "23.x", hookLevel: "both", difficulty: "high" },
  { id: "edr-3", name: "Microsoft Defender for Endpoint", vendor: "Microsoft", version: "latest", hookLevel: "both", difficulty: "high" },
  { id: "edr-4", name: "Elastic Security", vendor: "Elastic", version: "8.x", hookLevel: "user", difficulty: "medium" },
  { id: "edr-5", name: "Carbon Black Response", vendor: "VMware", version: "7.x", hookLevel: "both", difficulty: "high" },
  { id: "edr-6", name: "Cortex XDR", vendor: "Palo Alto", version: "3.x", hookLevel: "both", difficulty: "high" },
];

const SYSCALL_METHODS = [
  { id: "direct", label: "Direct Syscalls", desc: "Resolve SSN and call directly", risk: "medium" },
  { id: "indirect", label: "Indirect Syscalls", desc: "JMP to ntdll syscall instruction", risk: "low" },
  { id: "heaven", label: "Heaven's Gate", desc: "WoW64 32-to-64 bit transition", risk: "medium" },
  { id: "phantom", label: "Phantom DLL Hollowing", desc: "Map clean ntdll from transaction", risk: "low" },
  { id: "recycled", label: "Recycled Gate", desc: "Use non-hooked function's syscall stub", risk: "low" },
  { id: "tartarus", label: "TartarusGate", desc: "Resolve SSN from neighboring syscalls", risk: "low" },
];

const SLEEP_TECHNIQUES = [
  { id: "foliage", label: "Foliage", desc: "APC-based sleep with encrypted stack" },
  { id: "ekko", label: "Ekko", desc: "Timer-based sleep with ROP gadget chain" },
  { id: "deathsleep", label: "DeathSleep", desc: "Thread suspension with encrypted memory" },
  { id: "cronos", label: "Cronos", desc: "Kernel callback timer obfuscation" },
];

const TECHNIQUE_MATRIX: TechniqueScore[] = [
  {
    technique: "Direct Syscalls",
    category: "Execution",
    scores: { "edr-1": "partial", "edr-2": "effective", "edr-3": "effective", "edr-4": "effective", "edr-5": "effective", "edr-6": "partial" },
  },
  {
    technique: "Indirect Syscalls",
    category: "Execution",
    scores: { "edr-1": "effective", "edr-2": "effective", "edr-3": "effective", "edr-4": "effective", "edr-5": "effective", "edr-6": "effective" },
  },
  {
    technique: "NTDLL Unhooking",
    category: "Defense Evasion",
    scores: { "edr-1": "blocked", "edr-2": "partial", "edr-3": "effective", "edr-4": "effective", "edr-5": "partial", "edr-6": "partial" },
  },
  {
    technique: "Module Stomping",
    category: "Defense Evasion",
    scores: { "edr-1": "partial", "edr-2": "effective", "edr-3": "effective", "edr-4": "effective", "edr-5": "effective", "edr-6": "effective" },
  },
  {
    technique: "Sleep Encryption (Ekko)",
    category: "Defense Evasion",
    scores: { "edr-1": "partial", "edr-2": "effective", "edr-3": "effective", "edr-4": "effective", "edr-5": "effective", "edr-6": "effective" },
  },
  {
    technique: "ETW Patching",
    category: "Defense Evasion",
    scores: { "edr-1": "blocked", "edr-2": "blocked", "edr-3": "partial", "edr-4": "effective", "edr-5": "partial", "edr-6": "blocked" },
  },
  {
    technique: "Callback Removal",
    category: "Defense Evasion",
    scores: { "edr-1": "blocked", "edr-2": "partial", "edr-3": "partial", "edr-4": "effective", "edr-5": "partial", "edr-6": "partial" },
  },
  {
    technique: "Thread Stack Spoofing",
    category: "Defense Evasion",
    scores: { "edr-1": "effective", "edr-2": "effective", "edr-3": "effective", "edr-4": "effective", "edr-5": "effective", "edr-6": "effective" },
  },
];

function ScoreIcon({ score }: { score: string }) {
  if (score === "effective") return <CheckCircleIcon className="h-4 w-4 text-green-500" />;
  if (score === "partial") return <AlertTriangleIcon className="h-4 w-4 text-yellow-500" />;
  if (score === "blocked") return <XCircleIcon className="h-4 w-4 text-red-500" />;
  return <span className="h-4 w-4 text-muted-foreground">—</span>;
}

function DifficultyBadge({ difficulty }: { difficulty: string }) {
  const map: Record<string, "default" | "secondary" | "destructive" | "outline"> = {
    low: "outline",
    medium: "secondary",
    high: "default",
    extreme: "destructive",
  };
  return <Badge variant={map[difficulty] ?? "outline"}>{difficulty.toUpperCase()}</Badge>;
}

export default function EDREvasionPage() {
  const [selectedEDR, setSelectedEDR] = React.useState("edr-1");
  const [profileOpen, setProfileOpen] = React.useState(false);
  const [newProfile, setNewProfile] = React.useState({ name: "", vendor: "", version: "", hookLevel: "user", difficulty: "medium" });

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("EDR Evasion Lab")}</h1>
          <p className="text-muted-foreground">
            {t("Test and score evasion techniques against endpoint detection platforms")}
          </p>
        </div>
        <div className="flex gap-2">
          <Dialog open={profileOpen} onOpenChange={setProfileOpen}>
            <DialogTrigger asChild>
              <Button variant="outline"><ShieldOffIcon className="mr-2 h-4 w-4" />{t("New EDR Profile")}</Button>
            </DialogTrigger>
            <DialogContent className="sm:max-w-md">
              <DialogHeader><DialogTitle>{t("New Evasion Profile")}</DialogTitle></DialogHeader>
              <div className="grid gap-4 py-4">
                <div className="grid gap-2">
                  <Label>{t("EDR Name")}</Label>
                  <Input placeholder="CrowdStrike Falcon" value={newProfile.name} onChange={(e) => setNewProfile({ ...newProfile, name: e.target.value })} />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="grid gap-2">
                    <Label>{t("Vendor")}</Label>
                    <Input placeholder="CrowdStrike" value={newProfile.vendor} onChange={(e) => setNewProfile({ ...newProfile, vendor: e.target.value })} />
                  </div>
                  <div className="grid gap-2">
                    <Label>{t("Version")}</Label>
                    <Input placeholder="7.x" value={newProfile.version} onChange={(e) => setNewProfile({ ...newProfile, version: e.target.value })} />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="grid gap-2">
                    <Label>{t("Hook Level")}</Label>
                    <Select value={newProfile.hookLevel} onValueChange={(v) => setNewProfile({ ...newProfile, hookLevel: v })}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="kernel">Kernel</SelectItem>
                        <SelectItem value="user">User</SelectItem>
                        <SelectItem value="both">Both</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="grid gap-2">
                    <Label>{t("Difficulty")}</Label>
                    <Select value={newProfile.difficulty} onValueChange={(v) => setNewProfile({ ...newProfile, difficulty: v })}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="low">Low</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="extreme">Extreme</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <Button onClick={() => { console.log("New EDR profile:", newProfile); setProfileOpen(false); setNewProfile({ name: "", vendor: "", version: "", hookLevel: "user", difficulty: "medium" }); }}>
                  {t("Create Profile")}
                </Button>
              </div>
            </DialogContent>
          </Dialog>
          <Button>
            <SlidersHorizontalIcon className="mr-2 h-4 w-4" />
            {t("Run Assessment")}
          </Button>
        </div>
      </div>

      {/* Stats */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("EDR Profiles")}</CardTitle>
            <ShieldOffIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{EDR_PROFILES.length}</div>
            <p className="text-muted-foreground text-xs">{t("vendor profiles loaded")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Techniques")}</CardTitle>
            <TargetIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{TECHNIQUE_MATRIX.length}</div>
            <p className="text-muted-foreground text-xs">{t("scored techniques")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Syscall Methods")}</CardTitle>
            <ZapIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{SYSCALL_METHODS.length}</div>
            <p className="text-muted-foreground text-xs">{t("available methods")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Sleep Techniques")}</CardTitle>
            <EyeOffIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{SLEEP_TECHNIQUES.length}</div>
            <p className="text-muted-foreground text-xs">{t("obfuscation methods")}</p>
          </CardContent>
        </Card>
      </div>

      {/* EDR Profiles */}
      <Card>
        <CardHeader>
          <CardTitle>{t("EDR Profiles")}</CardTitle>
          <CardDescription>{t("Select a target EDR to view technique effectiveness")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {EDR_PROFILES.map((edr) => (
              <button
                key={edr.id}
                onClick={() => setSelectedEDR(edr.id)}
                className={`flex flex-col rounded-lg border p-3 text-left transition-colors hover:bg-accent/50 ${
                  selectedEDR === edr.id ? "border-primary bg-accent" : ""
                }`}
              >
                <div className="flex items-center justify-between">
                  <p className="font-semibold text-sm">{edr.name}</p>
                  <DifficultyBadge difficulty={edr.difficulty} />
                </div>
                <p className="mt-1 text-muted-foreground text-xs">
                  {edr.vendor} v{edr.version} · Hook: {edr.hookLevel}
                </p>
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Technique Scoring Matrix */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Technique Scoring Matrix")}</CardTitle>
          <CardDescription>
            {t("Effectiveness of each technique per EDR")}
            <span className="ml-3 inline-flex gap-3">
              <span className="inline-flex items-center gap-1 text-xs"><CheckCircleIcon className="h-3 w-3 text-green-500" /> Effective</span>
              <span className="inline-flex items-center gap-1 text-xs"><AlertTriangleIcon className="h-3 w-3 text-yellow-500" /> Partial</span>
              <span className="inline-flex items-center gap-1 text-xs"><XCircleIcon className="h-3 w-3 text-red-500" /> Blocked</span>
            </span>
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b">
                  <th className="p-2 text-left font-medium">{t("Technique")}</th>
                  {EDR_PROFILES.map((edr) => (
                    <th key={edr.id} className="p-2 text-center font-medium text-xs">
                      {edr.name.split(" ")[0]}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {TECHNIQUE_MATRIX.map((row) => (
                  <tr key={row.technique} className="border-b transition-colors hover:bg-accent/50">
                    <td className="p-2">
                      <p className="font-medium">{row.technique}</p>
                      <p className="text-muted-foreground text-xs">{row.category}</p>
                    </td>
                    {EDR_PROFILES.map((edr) => (
                      <td key={edr.id} className="p-2 text-center">
                        <div className="flex justify-center">
                          <ScoreIcon score={row.scores[edr.id] ?? "unknown"} />
                        </div>
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Syscall Methods */}
        <Card>
          <CardHeader>
            <CardTitle>{t("Syscall Methods")}</CardTitle>
            <CardDescription>{t("Low-level system call invocation techniques")}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {SYSCALL_METHODS.map((sc) => (
                <div key={sc.id} className="rounded-lg border p-3 transition-colors hover:bg-accent/50">
                  <div className="flex items-center justify-between">
                    <p className="font-medium text-sm">{sc.label}</p>
                    <Badge variant={sc.risk === "low" ? "outline" : "secondary"}>{sc.risk} risk</Badge>
                  </div>
                  <p className="mt-1 text-muted-foreground text-xs">{sc.desc}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Sleep Obfuscation */}
        <Card>
          <CardHeader>
            <CardTitle>{t("Sleep Obfuscation")}</CardTitle>
            <CardDescription>{t("Memory encryption during beacon sleep intervals")}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {SLEEP_TECHNIQUES.map((sl) => (
                <div key={sl.id} className="rounded-lg border p-3 transition-colors hover:bg-accent/50">
                  <p className="font-medium text-sm">{sl.label}</p>
                  <p className="mt-1 text-muted-foreground text-xs">{sl.desc}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
