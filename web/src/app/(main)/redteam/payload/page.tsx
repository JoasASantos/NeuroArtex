"use client";

import * as React from "react";
import {
  BoxIcon,
  ClockIcon,
  CpuIcon,
  DownloadIcon,
  FilterIcon,
  LayersIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldIcon,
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
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

type TabId = "generator" | "templates" | "history";
type PayloadFormat = "PE" | "ELF" | "DLL" | "Shellcode" | "Macro" | "HTA" | "MSI" | "PS1";
type EncodingType = "SGN" | "XOR" | "AES" | "RC4" | "XOR_Rolling" | "Custom";

interface PayloadTemplate {
  name: string;
  type: string;
  format: PayloadFormat;
  encoding: EncodingType[];
  evasionScore: number;
}

interface PayloadHistory {
  id: string;
  target: string;
  format: PayloadFormat;
  encodingChain: EncodingType[];
  avDetectionRate: string;
  timestamp: string;
  status: "success" | "partial" | "detected";
}

const MOCK_TEMPLATES: PayloadTemplate[] = [
  { name: "Staged HTTPS Reverse Shell", type: "Stager", format: "Shellcode", encoding: ["SGN", "AES"], evasionScore: 94 },
  { name: "DLL Sideload Proxy", type: "Loader", format: "DLL", encoding: ["XOR_Rolling", "RC4"], evasionScore: 91 },
  { name: "VBA Macro Dropper", type: "Dropper", format: "Macro", encoding: ["XOR"], evasionScore: 72 },
  { name: "Service Persistence PE", type: "Implant", format: "PE", encoding: ["SGN", "XOR", "AES"], evasionScore: 88 },
  { name: "Linux ELF Beacon", type: "Beacon", format: "ELF", encoding: ["AES", "RC4"], evasionScore: 95 },
  { name: "HTA Phishing Payload", type: "Dropper", format: "HTA", encoding: ["XOR_Rolling"], evasionScore: 67 },
  { name: "PowerShell Reflective Loader", type: "Loader", format: "PS1", encoding: ["AES", "SGN"], evasionScore: 83 },
  { name: "MSI Installer Backdoor", type: "Implant", format: "MSI", encoding: ["RC4", "XOR"], evasionScore: 79 },
];

const MOCK_HISTORY: PayloadHistory[] = [
  { id: "PLD-0042", target: "Windows 11 x64", format: "Shellcode", encodingChain: ["SGN", "AES", "XOR_Rolling"], avDetectionRate: "1/72", timestamp: "2024-12-28 14:32", status: "success" },
  { id: "PLD-0041", target: "Windows Server 2022", format: "DLL", encodingChain: ["RC4", "SGN"], avDetectionRate: "3/72", timestamp: "2024-12-28 11:15", status: "success" },
  { id: "PLD-0040", target: "Ubuntu 22.04", format: "ELF", encodingChain: ["AES", "XOR"], avDetectionRate: "0/42", timestamp: "2024-12-27 22:08", status: "success" },
  { id: "PLD-0039", target: "Windows 10 x64", format: "PE", encodingChain: ["XOR"], avDetectionRate: "18/72", timestamp: "2024-12-27 18:44", status: "detected" },
  { id: "PLD-0038", target: "macOS Sonoma", format: "Shellcode", encodingChain: ["SGN", "RC4", "AES"], avDetectionRate: "2/38", timestamp: "2024-12-27 09:21", status: "partial" },
  { id: "PLD-0037", target: "Windows 11 x64", format: "Macro", encodingChain: ["XOR_Rolling"], avDetectionRate: "12/72", timestamp: "2024-12-26 16:55", status: "detected" },
];

const formatColor: Record<PayloadFormat, string> = {
  PE: "bg-blue-500/10 text-blue-400",
  ELF: "bg-green-500/10 text-green-400",
  DLL: "bg-purple-500/10 text-purple-400",
  Shellcode: "bg-red-500/10 text-red-400",
  Macro: "bg-orange-500/10 text-orange-400",
  HTA: "bg-yellow-500/10 text-yellow-400",
  MSI: "bg-pink-500/10 text-pink-400",
  PS1: "bg-cyan-500/10 text-cyan-400",
};

const statusColor: Record<string, string> = {
  success: "bg-green-500/10 text-green-400",
  partial: "bg-yellow-500/10 text-yellow-400",
  detected: "bg-red-500/10 text-red-400",
};

function evasionColor(score: number) {
  if (score >= 90) return "text-green-400";
  if (score >= 75) return "text-yellow-400";
  return "text-red-400";
}

export default function PayloadFactoryPage() {
  const [activeTab, setActiveTab] = React.useState<TabId>("generator");
  const [search, setSearch] = React.useState("");
  const [genOS, setGenOS] = React.useState("Windows 11");
  const [genArch, setGenArch] = React.useState("x64");
  const [genFormat, setGenFormat] = React.useState<PayloadFormat>("Shellcode");
  const [genIterations, setGenIterations] = React.useState(5);
  const [selectedEncodings, setSelectedEncodings] = React.useState<EncodingType[]>(["SGN", "AES"]);

  const tabs: { id: TabId; label: string }[] = [
    { id: "generator", label: "Generator" },
    { id: "templates", label: "Templates" },
    { id: "history", label: "History" },
  ];

  const allEncodings: EncodingType[] = ["SGN", "XOR", "AES", "RC4", "XOR_Rolling", "Custom"];
  const allFormats: PayloadFormat[] = ["PE", "ELF", "DLL", "Shellcode", "Macro", "HTA", "MSI", "PS1"];

  const toggleEncoding = (enc: EncodingType) => {
    setSelectedEncodings((prev) =>
      prev.includes(enc) ? prev.filter((e) => e !== enc) : [...prev, enc],
    );
  };

  const filteredTemplates = MOCK_TEMPLATES.filter(
    (tpl) => !search || tpl.name.toLowerCase().includes(search.toLowerCase()),
  );

  const filteredHistory = MOCK_HISTORY.filter(
    (h) =>
      !search ||
      h.id.toLowerCase().includes(search.toLowerCase()) ||
      h.target.toLowerCase().includes(search.toLowerCase()),
  );

  const [genOpen, setGenOpen] = React.useState(false);
  const [newPayload, setNewPayload] = React.useState({ name: "", format: "Shellcode" as PayloadFormat, encoding: "AES" as EncodingType, target: "", output: "raw" });

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t("Payload Factory")}</h1>
          <p className="text-sm text-muted-foreground">
            {t("Polymorphic payload generation with multi-layer encoding chains")}
          </p>
        </div>
        <Dialog open={genOpen} onOpenChange={setGenOpen}>
          <DialogTrigger asChild>
            <Button>
              <PlusIcon className="mr-2 h-4 w-4" />
              {t("New Payload")}
            </Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{t("Generate Payload")}</DialogTitle></DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="grid gap-2"><Label>{t("Payload Name")}</Label><Input placeholder="HTTPS Reverse Shell" value={newPayload.name} onChange={(e) => setNewPayload({ ...newPayload, name: e.target.value })} /></div>
              <div className="grid grid-cols-2 gap-4">
                <div className="grid gap-2"><Label>{t("Format")}</Label>
                  <Select value={newPayload.format} onValueChange={(v) => setNewPayload({ ...newPayload, format: v as PayloadFormat })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>{(["PE", "ELF", "DLL", "Shellcode", "Macro", "HTA", "MSI", "PS1"] as PayloadFormat[]).map((f) => <SelectItem key={f} value={f}>{f}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div className="grid gap-2"><Label>{t("Encoding")}</Label>
                  <Select value={newPayload.encoding} onValueChange={(v) => setNewPayload({ ...newPayload, encoding: v as EncodingType })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>{(["SGN", "XOR", "AES", "RC4", "XOR_Rolling", "Custom"] as EncodingType[]).map((e) => <SelectItem key={e} value={e}>{e}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
              </div>
              <div className="grid gap-2"><Label>{t("Target / Listener")}</Label><Input placeholder="https://c2.example.com:443" value={newPayload.target} onChange={(e) => setNewPayload({ ...newPayload, target: e.target.value })} /></div>
              <div className="grid gap-2"><Label>{t("Output Format")}</Label>
                <Select value={newPayload.output} onValueChange={(v) => setNewPayload({ ...newPayload, output: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>{["raw", "base64", "hex", "csharp", "python", "powershell"].map((o) => <SelectItem key={o} value={o}>{o}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <Button onClick={() => { console.log("Generate payload:", newPayload); setGenOpen(false); }}>
                {t("Generate")}
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>

      <div className="grid grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <BoxIcon className="h-8 w-8 text-primary" />
              <div>
                <p className="text-2xl font-bold">247</p>
                <p className="text-xs text-muted-foreground">{t("Total Payloads")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <RefreshCwIcon className="h-8 w-8 text-purple-400" />
              <div>
                <p className="text-2xl font-bold">1,842</p>
                <p className="text-xs text-muted-foreground">{t("Polymorphic Variants")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <LayersIcon className="h-8 w-8 text-cyan-400" />
              <div>
                <p className="text-2xl font-bold">6</p>
                <p className="text-xs text-muted-foreground">{t("Active Encoders")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <ShieldIcon className="h-8 w-8 text-green-400" />
              <div>
                <p className="text-2xl font-bold">89.3%</p>
                <p className="text-xs text-muted-foreground">{t("Success Rate")}</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="flex items-center gap-3">
        <div className="flex rounded-md border">
          {tabs.map((tab) => (
            <Button
              key={tab.id}
              variant={activeTab === tab.id ? "secondary" : "ghost"}
              size="sm"
              onClick={() => setActiveTab(tab.id)}
            >
              {t(tab.label)}
            </Button>
          ))}
        </div>
        {activeTab !== "generator" && (
          <div className="relative flex-1">
            <SearchIcon className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder={t("Search...")}
              className="pl-10"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        )}
      </div>

      {activeTab === "generator" && (
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">{t("Payload Generator")}</CardTitle>
            <CardDescription>{t("Configure and generate a new polymorphic payload")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <div className="grid grid-cols-3 gap-4">
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Target OS")}</label>
                <div className="flex flex-wrap gap-2">
                  {["Windows 11", "Windows 10", "Windows Server 2022", "Ubuntu 22.04", "macOS Sonoma"].map((os) => (
                    <Button key={os} variant={genOS === os ? "default" : "outline"} size="sm" onClick={() => setGenOS(os)}>
                      {os}
                    </Button>
                  ))}
                </div>
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Architecture")}</label>
                <div className="flex gap-2">
                  {["x64", "x86", "ARM64"].map((arch) => (
                    <Button key={arch} variant={genArch === arch ? "default" : "outline"} size="sm" onClick={() => setGenArch(arch)}>
                      {arch}
                    </Button>
                  ))}
                </div>
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium">{t("Polymorphic Iterations")}</label>
                <Input
                  type="number"
                  min={1}
                  max={20}
                  value={genIterations}
                  onChange={(e) => setGenIterations(Number(e.target.value))}
                />
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-medium">{t("Output Format")}</label>
              <div className="flex flex-wrap gap-2">
                {allFormats.map((fmt) => (
                  <Button
                    key={fmt}
                    variant={genFormat === fmt ? "default" : "outline"}
                    size="sm"
                    onClick={() => setGenFormat(fmt)}
                  >
                    <Badge className={`mr-1 ${formatColor[fmt]}`}>{fmt}</Badge>
                  </Button>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-medium">{t("Encoding Chain")}</label>
              <div className="flex flex-wrap gap-2">
                {allEncodings.map((enc) => (
                  <Button
                    key={enc}
                    variant={selectedEncodings.includes(enc) ? "default" : "outline"}
                    size="sm"
                    onClick={() => toggleEncoding(enc)}
                  >
                    {enc}
                  </Button>
                ))}
              </div>
              {selectedEncodings.length > 0 && (
                <div className="flex items-center gap-1 text-xs text-muted-foreground">
                  <span>{t("Chain:")}</span>
                  {selectedEncodings.map((enc, i) => (
                    <React.Fragment key={enc}>
                      <Badge variant="outline" className="text-xs">{enc}</Badge>
                      {i < selectedEncodings.length - 1 && <span>→</span>}
                    </React.Fragment>
                  ))}
                </div>
              )}
            </div>

            <div className="flex gap-3">
              <Button>
                <ZapIcon className="mr-2 h-4 w-4" />
                {t("Generate Payload")}
              </Button>
              <Button variant="outline">
                <TargetIcon className="mr-2 h-4 w-4" />
                {t("Test Against AV")}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {activeTab === "templates" && (
        <div className="rounded-md border">
          <table className="w-full">
            <thead>
              <tr className="border-b bg-muted/50">
                <th className="p-3 text-left text-sm font-medium">{t("Name")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Type")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Format")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Encoding")}</th>
                <th className="p-3 text-right text-sm font-medium">{t("Evasion Score")}</th>
                <th className="p-3 text-right text-sm font-medium">{t("Actions")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredTemplates.map((tpl) => (
                <tr key={tpl.name} className="border-b transition-colors hover:bg-muted/30">
                  <td className="p-3 font-mono text-sm">{tpl.name}</td>
                  <td className="p-3">
                    <Badge variant="outline">{tpl.type}</Badge>
                  </td>
                  <td className="p-3">
                    <Badge className={formatColor[tpl.format]}>{tpl.format}</Badge>
                  </td>
                  <td className="p-3">
                    <div className="flex gap-1">
                      {tpl.encoding.map((e) => (
                        <Badge key={e} variant="outline" className="text-xs">{e}</Badge>
                      ))}
                    </div>
                  </td>
                  <td className={`p-3 text-right font-bold ${evasionColor(tpl.evasionScore)}`}>
                    {tpl.evasionScore}%
                  </td>
                  <td className="p-3 text-right">
                    <div className="flex justify-end gap-1">
                      <Button size="sm" variant="ghost"><PlayIcon className="h-4 w-4" /></Button>
                      <Button size="sm" variant="ghost"><DownloadIcon className="h-4 w-4" /></Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === "history" && (
        <div className="rounded-md border">
          <table className="w-full">
            <thead>
              <tr className="border-b bg-muted/50">
                <th className="p-3 text-left text-sm font-medium">{t("Payload ID")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Target")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Format")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Encoding Chain")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("AV Detection")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Time")}</th>
                <th className="p-3 text-left text-sm font-medium">{t("Status")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredHistory.map((h) => (
                <tr key={h.id} className="border-b transition-colors hover:bg-muted/30">
                  <td className="p-3 font-mono text-sm">{h.id}</td>
                  <td className="p-3 text-sm">{h.target}</td>
                  <td className="p-3">
                    <Badge className={formatColor[h.format]}>{h.format}</Badge>
                  </td>
                  <td className="p-3">
                    <div className="flex items-center gap-1">
                      {h.encodingChain.map((e, i) => (
                        <React.Fragment key={e}>
                          <Badge variant="outline" className="text-xs">{e}</Badge>
                          {i < h.encodingChain.length - 1 && <span className="text-xs text-muted-foreground">→</span>}
                        </React.Fragment>
                      ))}
                    </div>
                  </td>
                  <td className="p-3 font-mono text-sm">{h.avDetectionRate}</td>
                  <td className="p-3 text-xs text-muted-foreground">
                    <div className="flex items-center gap-1">
                      <ClockIcon className="h-3 w-3" />
                      {h.timestamp}
                    </div>
                  </td>
                  <td className="p-3">
                    <Badge className={statusColor[h.status]}>{h.status}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
