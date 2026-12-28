"use client";

import * as React from "react";

import { CpuIcon, FileSearchIcon, UploadIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

const TOOLS = [
  { name: "IDA Pro", desc: "Interactive disassembler for binary reverse engineering", status: "available" },
  { name: "Ghidra", desc: "NSA's software reverse engineering framework", status: "available" },
  { name: "Radare2 / rizin", desc: "Command-line reverse engineering framework", status: "available" },
  { name: "Binary Ninja", desc: "Binary analysis platform with IL-based analysis", status: "optional" },
  { name: "Hopper", desc: "macOS/Linux disassembler with pseudo-code generation", status: "optional" },
  { name: "objection", desc: "Runtime mobile exploration powered by Frida", status: "available" },
];

export default function BinaryAnalysisPage() {
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t("Binary Analysis")}</h1>
          <p className="text-muted-foreground">{t("Reverse engineering and binary analysis with IDA Pro, Ghidra, and more")}</p>
        </div>
        <Button>
          <UploadIcon className="mr-2 h-4 w-4" /> {t("Upload Binary")}
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Analysis Tools")}</CardTitle>
          <CardDescription>{t("Integrated reverse engineering tools")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {TOOLS.map((tool) => (
              <div key={tool.name} className="rounded-lg border p-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <CpuIcon className="h-5 w-5 text-primary" />
                    <span className="font-medium">{tool.name}</span>
                  </div>
                  <Badge variant={tool.status === "available" ? "default" : "outline"}>{tool.status}</Badge>
                </div>
                <p className="mt-2 text-sm text-muted-foreground">{tool.desc}</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Analysis Queue")}</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col items-center justify-center py-12 text-center">
            <FileSearchIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
            <h3 className="text-lg font-semibold">{t("No binaries queued")}</h3>
            <p className="text-sm text-muted-foreground">{t("Upload a binary to start automated reverse engineering analysis.")}</p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
