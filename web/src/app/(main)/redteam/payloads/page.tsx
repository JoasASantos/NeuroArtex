"use client";

import * as React from "react";

import {
  BombIcon,
  CopyIcon,
  DownloadIcon,
  EyeOffIcon,
  LayersIcon,
  LockIcon,
  PlusIcon,
  ShieldOffIcon,
  ZapIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

const FORMATS = [
  { value: "pe", label: "PE (.exe)", arch: "x64" },
  { value: "elf", label: "ELF (Linux)", arch: "x64" },
  { value: "dll", label: "DLL (Sideload)", arch: "x64" },
  { value: "shellcode", label: "Raw Shellcode", arch: "x64" },
  { value: "ps1", label: "PowerShell", arch: "any" },
  { value: "hta", label: "HTA", arch: "any" },
  { value: "vba", label: "VBA Macro", arch: "any" },
  { value: "iso", label: "ISO Container", arch: "x64" },
];

const ENCODERS = [
  { value: "sgn", label: "SGN (Shikata Ga Nai)", color: "text-red-500" },
  { value: "xor", label: "XOR (Custom Key)", color: "text-blue-500" },
  { value: "aes", label: "AES-256-CBC", color: "text-green-500" },
  { value: "rc4", label: "RC4 Stream", color: "text-yellow-500" },
];

const ANTI_ANALYSIS = [
  { id: "sandbox", label: "Sandbox Detection", desc: "Check for VM artifacts" },
  { id: "sleep", label: "Sleep Obfuscation", desc: "Encrypted sleep via timers" },
  { id: "unhook", label: "NTDLL Unhooking", desc: "Remap clean ntdll from disk" },
  { id: "amsi", label: "AMSI Bypass", desc: "Patch AmsiScanBuffer" },
  { id: "etw", label: "ETW Patching", desc: "Disable event tracing" },
  { id: "ppid", label: "PPID Spoofing", desc: "Spoof parent process" },
  { id: "blockdlls", label: "Block Non-MS DLLs", desc: "Prevent 3rd-party DLL injection" },
  { id: "stomping", label: "Module Stomping", desc: "Overwrite legitimate module" },
];

const MOCK_PAYLOADS = [
  { id: "pl-001", name: "beacon_https_x64", format: "PE (.exe)", arch: "x64", encodingChain: ["SGN", "AES-256"], antiAnalysis: ["Sandbox Detection", "NTDLL Unhooking", "ETW Patching"], size: "284 KB", status: "ready" as const },
  { id: "pl-002", name: "stager_dll_sideload", format: "DLL (Sideload)", arch: "x64", encodingChain: ["XOR", "RC4"], antiAnalysis: ["Sleep Obfuscation", "AMSI Bypass"], size: "156 KB", status: "ready" as const },
  { id: "pl-003", name: "macro_dropper_v2", format: "VBA Macro", arch: "any", encodingChain: ["XOR"], antiAnalysis: ["AMSI Bypass", "ETW Patching"], size: "12 KB", status: "building" as const },
];

function StatusBadge({ status }: { status: string }) {
  const variant = status === "ready" ? "default" : status === "building" ? "secondary" : "destructive";
  return <Badge variant={variant}>{status}</Badge>;
}

export default function PayloadFactoryPage() {
  const [selectedFormat, setSelectedFormat] = React.useState("pe");
  const [selectedEncoders, setSelectedEncoders] = React.useState<string[]>(["sgn", "aes"]);
  const [enabledAntiAnalysis, setEnabledAntiAnalysis] = React.useState<string[]>(["sandbox", "unhook", "etw"]);

  const toggleEncoder = (enc: string) => {
    setSelectedEncoders((prev) => (prev.includes(enc) ? prev.filter((e) => e !== enc) : [...prev, enc]));
  };

  const toggleAntiAnalysis = (id: string) => {
    setEnabledAntiAnalysis((prev) => (prev.includes(id) ? prev.filter((e) => e !== id) : [...prev, id]));
  };

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Payload Factory")}</h1>
          <p className="text-muted-foreground">{t("Build, encode, and obfuscate payloads with multi-stage encoding chains")}</p>
        </div>
        <Button><PlusIcon className="mr-2 h-4 w-4" />{t("New Payload")}</Button>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Payloads Built")}</CardTitle>
            <BombIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent><div className="font-bold text-2xl">{MOCK_PAYLOADS.length}</div><p className="text-muted-foreground text-xs">{t("in current session")}</p></CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Formats")}</CardTitle>
            <LayersIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent><div className="font-bold text-2xl">{FORMATS.length}</div><p className="text-muted-foreground text-xs">{t("output formats")}</p></CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Encoders")}</CardTitle>
            <LockIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent><div className="font-bold text-2xl">{ENCODERS.length}</div><p className="text-muted-foreground text-xs">{t("encoding algorithms")}</p></CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Anti-Analysis")}</CardTitle>
            <ShieldOffIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent><div className="font-bold text-2xl">{ANTI_ANALYSIS.length}</div><p className="text-muted-foreground text-xs">{t("evasion techniques")}</p></CardContent>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>{t("Output Format")}</CardTitle><CardDescription>{t("Select the payload delivery format")}</CardDescription></CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 gap-2">
              {FORMATS.map((fmt) => (
                <button key={fmt.value} onClick={() => setSelectedFormat(fmt.value)} className={`flex items-center justify-between rounded-lg border p-3 text-left transition-colors hover:bg-accent/50 ${selectedFormat === fmt.value ? "border-primary bg-accent" : ""}`}>
                  <div><p className="font-medium text-sm">{fmt.label}</p><p className="text-muted-foreground text-xs">{fmt.arch}</p></div>
                  {selectedFormat === fmt.value && <ZapIcon className="h-4 w-4 text-primary" />}
                </button>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>{t("Encoding Chain")}</CardTitle><CardDescription>{t("Stack encoders in order — each wraps the previous layer")}</CardDescription></CardHeader>
          <CardContent>
            <div className="space-y-2">
              {ENCODERS.map((enc) => (
                <button key={enc.value} onClick={() => toggleEncoder(enc.value)} className={`flex w-full items-center justify-between rounded-lg border p-3 text-left transition-colors hover:bg-accent/50 ${selectedEncoders.includes(enc.value) ? "border-primary bg-accent" : ""}`}>
                  <div className="flex items-center gap-3">
                    {selectedEncoders.includes(enc.value) && <Badge variant="outline" className="text-xs">{selectedEncoders.indexOf(enc.value) + 1}</Badge>}
                    <p className="font-medium text-sm">{enc.label}</p>
                  </div>
                  <span className={`text-xs ${enc.color}`}>{selectedEncoders.includes(enc.value) ? "Active" : "Off"}</span>
                </button>
              ))}
            </div>
            {selectedEncoders.length > 0 && (
              <div className="mt-4 rounded-lg bg-muted p-3">
                <p className="mb-1 font-medium text-xs">{t("Chain Order:")}</p>
                <p className="text-muted-foreground text-sm">{t("Payload")} → {selectedEncoders.map((e) => ENCODERS.find((en) => en.value === e)?.label).join(" → ")}</p>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader><CardTitle>{t("Anti-Analysis Techniques")}</CardTitle><CardDescription>{t("Toggle evasion features to embed in the payload")}</CardDescription></CardHeader>
        <CardContent>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {ANTI_ANALYSIS.map((aa) => (
              <button key={aa.id} onClick={() => toggleAntiAnalysis(aa.id)} className={`flex flex-col rounded-lg border p-3 text-left transition-colors hover:bg-accent/50 ${enabledAntiAnalysis.includes(aa.id) ? "border-primary bg-accent" : ""}`}>
                <div className="flex items-center justify-between">
                  <p className="font-medium text-sm">{aa.label}</p>
                  <EyeOffIcon className={`h-3.5 w-3.5 ${enabledAntiAnalysis.includes(aa.id) ? "text-primary" : "text-muted-foreground"}`} />
                </div>
                <p className="mt-1 text-muted-foreground text-xs">{aa.desc}</p>
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>{t("Generated Payloads")}</CardTitle><CardDescription>{t("Previously built payloads in this session")}</CardDescription></CardHeader>
        <CardContent>
          <div className="space-y-3">
            {MOCK_PAYLOADS.map((pl) => (
              <div key={pl.id} className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50">
                <div className="flex items-center gap-4">
                  <BombIcon className="h-5 w-5 text-muted-foreground" />
                  <div><p className="font-medium">{pl.name}</p><p className="text-muted-foreground text-sm">{pl.format} · {pl.arch} · {pl.size}</p></div>
                </div>
                <div className="flex items-center gap-3">
                  <div className="flex flex-wrap gap-1">{pl.encodingChain.map((enc) => <Badge key={enc} variant="outline" className="text-xs">{enc}</Badge>)}</div>
                  <StatusBadge status={pl.status} />
                  <Button variant="ghost" size="icon"><CopyIcon className="h-4 w-4" /></Button>
                  <Button variant="ghost" size="icon"><DownloadIcon className="h-4 w-4" /></Button>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
