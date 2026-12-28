"use client";

import { CodeIcon, PlusIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

const HOOK_TEMPLATES = [
  { name: "SSL Pinning Bypass", target: "Android/iOS", desc: "Bypass certificate pinning for traffic interception" },
  {
    name: "Root/Jailbreak Detection Bypass",
    target: "Android/iOS",
    desc: "Disable root and jailbreak detection checks",
  },
  {
    name: "Crypto Key Extraction",
    target: "Android/iOS",
    desc: "Hook encryption functions to extract keys at runtime",
  },
  { name: "API Call Logger", target: "Android/iOS", desc: "Log all network API calls with request/response bodies" },
  { name: "SharedPrefs/Keychain Dump", target: "Android/iOS", desc: "Extract stored credentials and tokens" },
  { name: "Debug Mode Enabler", target: "Android", desc: "Enable debug features in production apps" },
  { name: "Method Tracer", target: "Android/iOS", desc: "Trace method calls with arguments and return values" },
  { name: "Biometric Bypass", target: "Android/iOS", desc: "Bypass fingerprint and face recognition auth" },
];

export default function FridaPage() {
  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Frida Instrumentation")}</h1>
          <p className="text-muted-foreground">{t("Dynamic instrumentation for Android and iOS applications")}</p>
        </div>
        <Button>
          <PlusIcon className="mr-2 h-4 w-4" />
          {t("New Hook Script")}
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t("Hook Templates")}</CardTitle>
          <CardDescription>{t("Pre-built Frida scripts for common mobile pentest tasks")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-3 md:grid-cols-2">
            {HOOK_TEMPLATES.map((hook) => (
              <div
                key={hook.name}
                className="flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50"
              >
                <div className="flex items-center gap-3">
                  <CodeIcon className="h-5 w-5 text-primary" />
                  <div>
                    <p className="font-medium text-sm">{hook.name}</p>
                    <p className="text-muted-foreground text-xs">{hook.desc}</p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant="outline">{hook.target}</Badge>
                  <Button variant="ghost" size="sm">
                    {t("Deploy")}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
