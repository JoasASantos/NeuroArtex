"use client";

import * as React from "react";

import {
  CheckCircleIcon,
  CpuIcon,
  FileSearchIcon,
  PlayIcon,
  SendIcon,
  TerminalIcon,
  UploadIcon,
  XCircleIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

const TOOLS = [
  {
    name: "Radare2",
    desc: "Open-source reverse engineering framework with CLI, scripting, and r2ghidra decompiler",
    status: "installed",
    capabilities: ["Analyze", "Disassemble", "Decompile (r2ghidra)", "ROP Gadgets", "Hex Dump", "Strings", "Entropy"],
  },
  {
    name: "IDA Pro",
    desc: "Interactive disassembler for binary reverse engineering with Hex-Rays decompiler",
    status: "available",
    capabilities: ["Disassemble", "Decompile", "Cross-refs", "Functions", "Imports/Exports", "IDAPython"],
  },
  {
    name: "Ghidra",
    desc: "NSA's software reverse engineering framework with decompiler and scripting",
    status: "available",
    capabilities: ["Disassemble", "Decompile", "Data Flow", "Call Graph", "Ghidra Script", "Patch"],
  },
  {
    name: "Binary Ninja",
    desc: "Binary analysis platform with IL-based analysis and plugin ecosystem",
    status: "optional",
    capabilities: ["MLIL/HLIL", "Type Recovery", "Triage", "Plugins"],
  },
  {
    name: "Hopper",
    desc: "macOS/Linux disassembler with pseudo-code generation",
    status: "optional",
    capabilities: ["Disassemble", "Pseudo-code", "CFG", "Objective-C"],
  },
  {
    name: "objection",
    desc: "Runtime mobile exploration powered by Frida for dynamic analysis",
    status: "available",
    capabilities: ["Explore", "Patch", "Dump", "Hook"],
  },
];

const R2_QUICK_COMMANDS = [
  { cmd: "aaa", desc: "Full analysis" },
  { cmd: "afl", desc: "List functions" },
  { cmd: "pdf @ main", desc: "Disassemble main" },
  { cmd: "pdg @ main", desc: "Decompile main (r2ghidra)" },
  { cmd: "/R/", desc: "Search ROP gadgets" },
  { cmd: "px 256 @ entry0", desc: "Hex dump at entry" },
  { cmd: "iz", desc: "Strings in data" },
  { cmd: "ii", desc: "Imports" },
  { cmd: "iE", desc: "Exports" },
  { cmd: "p=e 256 @ 0", desc: "Entropy graph" },
];

function StatusIcon({ status }: { status: string }) {
  if (status === "installed") return <CheckCircleIcon className="h-4 w-4 text-green-500" />;
  if (status === "available") return <CheckCircleIcon className="h-4 w-4 text-blue-500" />;
  return <XCircleIcon className="h-4 w-4 text-muted-foreground" />;
}

export default function BinaryAnalysisPage() {
  const [r2Command, setR2Command] = React.useState("");
  const [r2Output, setR2Output] = React.useState("");
  const [r2Running, setR2Running] = React.useState(false);

  const handleR2Run = () => {
    if (!r2Command.trim()) return;
    setR2Running(true);
    setTimeout(() => {
      setR2Output(`[0x00000000]> ${r2Command}\n(r2 output will appear here when connected to a binary)`);
      setR2Running(false);
    }, 500);
  };

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Binary Analysis")}</h1>
          <p className="text-muted-foreground">{t("Reverse engineering with Radare2, IDA Pro, Ghidra, and more")}</p>
        </div>
        <Button>
          <UploadIcon className="mr-2 h-4 w-4" /> {t("Upload Binary")}
        </Button>
      </div>

      {/* Radare2 Console */}
      <Card className="border-primary/30">
        <CardHeader>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <TerminalIcon className="h-5 w-5 text-primary" />
              <CardTitle>{t("Radare2 Console")}</CardTitle>
              <Badge variant="default" className="bg-green-600">
                {t("r2 installed")}
              </Badge>
            </div>
          </div>
          <CardDescription>{t("Interactive radare2 shell — run commands against loaded binaries")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-1.5">
            {R2_QUICK_COMMANDS.map((qc) => (
              <button
                key={qc.cmd}
                onClick={() => {
                  setR2Command(qc.cmd);
                }}
                className="rounded border px-2 py-0.5 font-mono text-xs transition-colors hover:bg-accent hover:text-accent-foreground"
                title={qc.desc}
              >
                {qc.cmd}
              </button>
            ))}
          </div>

          <div className="flex gap-2">
            <div className="relative flex-1">
              <span className="absolute top-1/2 left-3 -translate-y-1/2 font-mono text-muted-foreground text-xs">
                [0x00]&gt;
              </span>
              <input
                value={r2Command}
                onChange={(e) => setR2Command(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleR2Run();
                }}
                placeholder="r2 command..."
                className="w-full rounded-md border bg-background py-2 pr-3 pl-16 font-mono text-sm focus:outline-none focus:ring-1 focus:ring-primary"
              />
            </div>
            <Button onClick={handleR2Run} disabled={r2Running} size="sm">
              {r2Running ? <CpuIcon className="mr-1 h-4 w-4 animate-spin" /> : <PlayIcon className="mr-1 h-4 w-4" />}
              {t("Run")}
            </Button>
          </div>

          {r2Output && (
            <pre className="max-h-64 overflow-auto rounded-md bg-black/90 p-4 font-mono text-green-400 text-xs">
              {r2Output}
            </pre>
          )}
        </CardContent>
      </Card>

      {/* Tools Grid */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Analysis Tools")}</CardTitle>
          <CardDescription>{t("Integrated reverse engineering tools with per-tool capabilities")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {TOOLS.map((tool) => (
              <div key={tool.name} className="space-y-3 rounded-lg border p-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <StatusIcon status={tool.status} />
                    <span className="font-medium">{tool.name}</span>
                  </div>
                  <Badge
                    variant={
                      tool.status === "installed" ? "default" : tool.status === "available" ? "secondary" : "outline"
                    }
                  >
                    {tool.status}
                  </Badge>
                </div>
                <p className="text-muted-foreground text-sm">{tool.desc}</p>
                <div className="flex flex-wrap gap-1">
                  {tool.capabilities.map((cap) => (
                    <span key={cap} className="rounded bg-muted px-1.5 py-0.5 font-medium text-[10px]">
                      {cap}
                    </span>
                  ))}
                </div>
                <Button variant="outline" size="sm" className="w-full" disabled={tool.status === "optional"}>
                  <SendIcon className="mr-1.5 h-3 w-3" /> {t("Launch")}
                </Button>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Analysis Queue */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Analysis Queue")}</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col items-center justify-center py-12 text-center">
            <FileSearchIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
            <h3 className="font-semibold text-lg">{t("No binaries queued")}</h3>
            <p className="text-muted-foreground text-sm">
              {t("Upload a binary to start automated reverse engineering analysis.")}
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
