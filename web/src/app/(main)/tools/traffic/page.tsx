"use client";

import * as React from "react";

import {
  ArrowLeftRightIcon,
  FilterIcon,
  KeyIcon,
  PlusIcon,
  RadioIcon,
  ShieldIcon,
  ZapIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";

interface ProxyRule {
  id: string;
  name: string;
  type: "match_replace" | "intercept" | "drop" | "modify_header";
  pattern: string;
  replacement: string;
  enabled: boolean;
  hits: number;
}

interface SessionEntry {
  id: string;
  domain: string;
  cookies: number;
  tokens: number;
  lastSeen: string;
  risk: "high" | "medium" | "low";
}

const PROXY_RULES: ProxyRule[] = [
  { id: "pr-1", name: "Remove CSP Headers", type: "modify_header", pattern: "Content-Security-Policy: *", replacement: "(removed)", enabled: true, hits: 142 },
  { id: "pr-2", name: "Downgrade HTTPS", type: "match_replace", pattern: "Strict-Transport-Security: *", replacement: "(removed)", enabled: true, hits: 89 },
  { id: "pr-3", name: "JWT Algorithm Swap", type: "match_replace", pattern: '"alg":"RS256"', replacement: '"alg":"none"', enabled: false, hits: 0 },
  { id: "pr-4", name: "Add Debug Header", type: "modify_header", pattern: "(request)", replacement: "X-Debug: true", enabled: true, hits: 456 },
  { id: "pr-5", name: "Drop WAF Telemetry", type: "drop", pattern: "*.waf-telemetry.*.com", replacement: "(dropped)", enabled: true, hits: 234 },
  { id: "pr-6", name: "CORS Wildcard Inject", type: "modify_header", pattern: "Access-Control-Allow-Origin: *", replacement: "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true", enabled: false, hits: 0 },
];

const JWT_SAMPLE = {
  header: '{\n  "alg": "RS256",\n  "typ": "JWT",\n  "kid": "key-01"\n}',
  payload: '{\n  "sub": "1234567890",\n  "name": "admin",\n  "role": "user",\n  "iat": 1735344000,\n  "exp": 1735430400\n}',
  attacks: [
    { name: "Algorithm None", desc: "Change alg to 'none', strip signature" },
    { name: "HMAC Confusion", desc: "Change RS256 to HS256, sign with public key" },
    { name: "KID Injection", desc: "Inject path traversal in kid parameter" },
    { name: "JKU/X5U Spoof", desc: "Point JKU header to attacker-controlled JWKS" },
    { name: "Claim Tampering", desc: "Modify role claim from 'user' to 'admin'" },
  ],
};

const SESSION_ENTRIES: SessionEntry[] = [
  { id: "se-1", domain: "app.target.com", cookies: 8, tokens: 2, lastSeen: "12s ago", risk: "high" },
  { id: "se-2", domain: "api.target.com", cookies: 3, tokens: 1, lastSeen: "45s ago", risk: "high" },
  { id: "se-3", domain: "auth.target.com", cookies: 5, tokens: 3, lastSeen: "2m ago", risk: "medium" },
  { id: "se-4", domain: "cdn.target.com", cookies: 2, tokens: 0, lastSeen: "5m ago", risk: "low" },
  { id: "se-5", domain: "admin.target.com", cookies: 6, tokens: 2, lastSeen: "1m ago", risk: "high" },
];

export default function TrafficManipulationPage() {
  const [wsEnabled, setWsEnabled] = React.useState(false);

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Traffic Manipulation")}</h1>
          <p className="text-muted-foreground">
            {t("Intercept, modify, and analyze HTTP/WebSocket traffic with advanced proxy rules")}
          </p>
        </div>
        <div className="flex gap-2">
          <Button
            variant={wsEnabled ? "default" : "outline"}
            onClick={() => setWsEnabled(!wsEnabled)}
          >
            <RadioIcon className="mr-2 h-4 w-4" />
            {t("WebSocket")} {wsEnabled ? "ON" : "OFF"}
          </Button>
          <Button>
            <PlusIcon className="mr-2 h-4 w-4" />
            {t("Add Rule")}
          </Button>
        </div>
      </div>

      {/* Stats */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Proxy Rules")}</CardTitle>
            <FilterIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{PROXY_RULES.length}</div>
            <p className="text-muted-foreground text-xs">{PROXY_RULES.filter((r) => r.enabled).length} {t("active")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Rule Hits")}</CardTitle>
            <ZapIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{PROXY_RULES.reduce((s, r) => s + r.hits, 0)}</div>
            <p className="text-muted-foreground text-xs">{t("total matches")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("Sessions")}</CardTitle>
            <ShieldIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{SESSION_ENTRIES.length}</div>
            <p className="text-muted-foreground text-xs">{t("tracked sessions")}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="font-medium text-sm">{t("JWT Attacks")}</CardTitle>
            <KeyIcon className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="font-bold text-2xl">{JWT_SAMPLE.attacks.length}</div>
            <p className="text-muted-foreground text-xs">{t("available attacks")}</p>
          </CardContent>
        </Card>
      </div>

      {/* Proxy Rules */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Proxy Rules")}</CardTitle>
          <CardDescription>{t("Match and replace rules for intercepted traffic")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {PROXY_RULES.map((rule) => (
              <div
                key={rule.id}
                className={`flex items-center justify-between rounded-lg border p-4 transition-colors hover:bg-accent/50 ${
                  !rule.enabled ? "opacity-50" : ""
                }`}
              >
                <div className="flex items-center gap-4">
                  <ArrowLeftRightIcon className="h-5 w-5 text-muted-foreground" />
                  <div>
                    <p className="font-medium">{rule.name}</p>
                    <p className="font-mono text-muted-foreground text-xs">
                      {rule.pattern} → {rule.replacement}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <Badge variant="outline">{rule.type}</Badge>
                  <Badge variant="secondary">{rule.hits} hits</Badge>
                  <Badge variant={rule.enabled ? "default" : "outline"}>
                    {rule.enabled ? "ON" : "OFF"}
                  </Badge>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* JWT Panel */}
        <Card>
          <CardHeader>
            <CardTitle>{t("JWT Analysis & Attack")}</CardTitle>
            <CardDescription>{t("Decode, tamper, and forge JSON Web Tokens")}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div>
                <p className="mb-1 font-medium text-xs text-red-500">{t("HEADER")}</p>
                <div className="rounded bg-muted p-2 font-mono text-xs whitespace-pre">{JWT_SAMPLE.header}</div>
              </div>
              <div>
                <p className="mb-1 font-medium text-xs text-purple-500">{t("PAYLOAD")}</p>
                <div className="rounded bg-muted p-2 font-mono text-xs whitespace-pre">{JWT_SAMPLE.payload}</div>
              </div>
              <div>
                <p className="mb-2 font-medium text-xs text-muted-foreground">{t("ATTACKS")}</p>
                <div className="space-y-1">
                  {JWT_SAMPLE.attacks.map((atk) => (
                    <div key={atk.name} className="flex items-center justify-between rounded border p-2 transition-colors hover:bg-accent/50">
                      <div>
                        <p className="font-medium text-xs">{atk.name}</p>
                        <p className="text-muted-foreground text-xs">{atk.desc}</p>
                      </div>
                      <Button variant="ghost" size="sm" className="h-6 px-2 text-xs">
                        {t("Run")}
                      </Button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Session Analysis */}
        <Card>
          <CardHeader>
            <CardTitle>{t("Session Analysis")}</CardTitle>
            <CardDescription>{t("Captured session data across domains")}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {SESSION_ENTRIES.map((se) => (
                <div key={se.id} className="rounded-lg border p-3 transition-colors hover:bg-accent/50">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="font-medium text-sm">{se.domain}</p>
                      <p className="text-muted-foreground text-xs">
                        {se.cookies} cookies · {se.tokens} tokens · {se.lastSeen}
                      </p>
                    </div>
                    <Badge variant={se.risk === "high" ? "destructive" : se.risk === "medium" ? "default" : "secondary"}>
                      {se.risk}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
