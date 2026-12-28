"use client";

import * as React from "react";

import {
  CameraIcon,
  CircleIcon,
  CodeIcon,
  CookieIcon,
  GlobeIcon,
  LinkIcon,
  ListIcon,
  NetworkIcon,
  PlayIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  TerminalIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";

type TabKey = "playwright" | "devtools";

interface NetworkEntry {
  id: string;
  timestamp: string;
  method: string;
  url: string;
  status: number;
  size: string;
  type: string;
}

interface ConsoleEntry {
  id: string;
  level: "error" | "warn" | "info" | "log";
  message: string;
  timestamp: string;
}

const DEVICE_PRESETS = [
  { name: "iPhone 15 Pro", width: 393, height: 852, ua: "iPhone", scale: 3 },
  { name: "iPad Pro 12.9", width: 1024, height: 1366, ua: "iPad", scale: 2 },
  { name: "Pixel 8", width: 412, height: 915, ua: "Pixel", scale: 2.625 },
  { name: "Galaxy S24", width: 360, height: 780, ua: "Samsung", scale: 3 },
  { name: "Desktop 1920x1080", width: 1920, height: 1080, ua: "Desktop", scale: 1 },
  { name: "Desktop 1440x900", width: 1440, height: 900, ua: "Desktop", scale: 1 },
];

const MOCK_NETWORK: NetworkEntry[] = [
  {
    id: "1",
    timestamp: "12:30:01",
    method: "GET",
    url: "https://example.com/",
    status: 200,
    size: "14.2 KB",
    type: "document",
  },
  {
    id: "2",
    timestamp: "12:30:01",
    method: "GET",
    url: "https://example.com/style.css",
    status: 200,
    size: "3.1 KB",
    type: "stylesheet",
  },
  {
    id: "3",
    timestamp: "12:30:02",
    method: "GET",
    url: "https://example.com/api/config",
    status: 200,
    size: "892 B",
    type: "fetch",
  },
  {
    id: "4",
    timestamp: "12:30:02",
    method: "POST",
    url: "https://example.com/api/analytics",
    status: 204,
    size: "0 B",
    type: "fetch",
  },
];

const MOCK_CONSOLE: ConsoleEntry[] = [
  { id: "1", level: "info", message: "[Playwright] Browser launched: chromium 128.0", timestamp: "12:30:00" },
  { id: "2", level: "log", message: "Page loaded: https://example.com/", timestamp: "12:30:01" },
  {
    id: "3",
    level: "warn",
    message: "Mixed content warning: loading HTTP resource on HTTPS page",
    timestamp: "12:30:02",
  },
  {
    id: "4",
    level: "error",
    message: "CSP violation: Refused to load script from 'https://cdn.tracker.com'",
    timestamp: "12:30:02",
  },
];

const CONSOLE_COLORS: Record<string, string> = {
  error: "text-red-500",
  warn: "text-yellow-500",
  info: "text-blue-400",
  log: "text-foreground",
};

const MOCK_COOKIES = [
  {
    name: "session_id",
    value: "a3f8...c291",
    domain: "example.com",
    path: "/",
    secure: true,
    httpOnly: true,
    sameSite: "Lax",
  },
  {
    name: "csrf_token",
    value: "x9k2...m4p7",
    domain: "example.com",
    path: "/",
    secure: true,
    httpOnly: false,
    sameSite: "Strict",
  },
  {
    name: "_ga",
    value: "GA1.2...8371",
    domain: ".example.com",
    path: "/",
    secure: false,
    httpOnly: false,
    sameSite: "None",
  },
];

export default function BrowserAutomationPage() {
  const [activeTab, setActiveTab] = React.useState<TabKey>("playwright");
  const [browser, setBrowser] = React.useState("chromium");
  const [url, setUrl] = React.useState("https://");
  const [jsCode, setJsCode] = React.useState("document.title");
  const [jsOutput, setJsOutput] = React.useState("");
  const [dtHost, setDtHost] = React.useState("localhost");
  const [dtPort, setDtPort] = React.useState("9222");
  const [sessionOpen, setSessionOpen] = React.useState(false);
  const [newSession, setNewSession] = React.useState({ url: "", proxy: "", userAgent: "default", headless: "true" });

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-bold text-2xl tracking-tight">{t("Browser Automation & DevTools")}</h1>
          <p className="text-muted-foreground">
            {t("Playwright browser automation and Chrome DevTools Protocol integration for web pentesting")}
          </p>
        </div>
        <Dialog open={sessionOpen} onOpenChange={setSessionOpen}>
          <DialogTrigger asChild>
            <Button><PlayIcon className="mr-2 h-4 w-4" />{t("New Session")}</Button>
          </DialogTrigger>
          <DialogContent className="sm:max-w-md">
            <DialogHeader><DialogTitle>{t("New Browser Session")}</DialogTitle></DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="grid gap-2"><Label>{t("Target URL")}</Label><Input placeholder="https://target.com" value={newSession.url} onChange={(e) => setNewSession({ ...newSession, url: e.target.value })} /></div>
              <div className="grid gap-2"><Label>{t("Proxy (optional)")}</Label><Input placeholder="socks5://127.0.0.1:1080" value={newSession.proxy} onChange={(e) => setNewSession({ ...newSession, proxy: e.target.value })} /></div>
              <div className="grid grid-cols-2 gap-4">
                <div className="grid gap-2"><Label>{t("User Agent")}</Label>
                  <Select value={newSession.userAgent} onValueChange={(v) => setNewSession({ ...newSession, userAgent: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="default">Default</SelectItem>
                      <SelectItem value="chrome">Chrome Latest</SelectItem>
                      <SelectItem value="firefox">Firefox Latest</SelectItem>
                      <SelectItem value="mobile">Mobile Safari</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="grid gap-2"><Label>{t("Headless")}</Label>
                  <Select value={newSession.headless} onValueChange={(v) => setNewSession({ ...newSession, headless: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="true">Yes</SelectItem>
                      <SelectItem value="false">No (Visible)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <Button onClick={() => { console.log("New browser session:", newSession); setSessionOpen(false); setNewSession({ url: "", proxy: "", userAgent: "default", headless: "true" }); }}>{t("Launch Session")}</Button>
            </div>
          </DialogContent>
        </Dialog>
      </div>

      {/* Tab Switcher */}
      <div className="flex w-fit gap-1 rounded-lg bg-muted p-1">
        <button
          onClick={() => setActiveTab("playwright")}
          className={`rounded-md px-4 py-2 font-medium text-sm transition-colors ${activeTab === "playwright" ? "bg-background shadow-sm" : "hover:bg-background/50"}`}
        >
          <CircleIcon className="mr-1.5 inline h-4 w-4" />
          {t("Playwright")}
        </button>
        <button
          onClick={() => setActiveTab("devtools")}
          className={`rounded-md px-4 py-2 font-medium text-sm transition-colors ${activeTab === "devtools" ? "bg-background shadow-sm" : "hover:bg-background/50"}`}
        >
          <TerminalIcon className="mr-1.5 inline h-4 w-4" />
          {t("DevTools Console")}
        </button>
      </div>

      {activeTab === "playwright" && (
        <>
          {/* Browser + URL Bar */}
          <Card>
            <CardContent className="space-y-4 pt-6">
              <div className="flex gap-3">
                <Select value={browser} onValueChange={setBrowser}>
                  <SelectTrigger className="w-40">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="chromium">Chromium</SelectItem>
                    <SelectItem value="firefox">Firefox</SelectItem>
                    <SelectItem value="webkit">WebKit</SelectItem>
                  </SelectContent>
                </Select>
                <input
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://target.example.com"
                  className="flex-1 rounded-md border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-primary"
                />
                <Button>
                  <GlobeIcon className="mr-1.5 h-4 w-4" /> {t("Navigate")}
                </Button>
              </div>

              <div className="flex flex-wrap gap-2">
                <Button variant="outline" size="sm">
                  <CameraIcon className="mr-1.5 h-3 w-3" /> {t("Screenshot")}
                </Button>
                <Button variant="outline" size="sm">
                  <LinkIcon className="mr-1.5 h-3 w-3" /> {t("Extract Links")}
                </Button>
                <Button variant="outline" size="sm">
                  <ListIcon className="mr-1.5 h-3 w-3" /> {t("Extract Forms")}
                </Button>
                <Button variant="outline" size="sm">
                  <ShieldCheckIcon className="mr-1.5 h-3 w-3" /> {t("Check Headers")}
                </Button>
                <Button variant="outline" size="sm">
                  <NetworkIcon className="mr-1.5 h-3 w-3" /> {t("Crawl")}
                </Button>
                <Button variant="outline" size="sm">
                  <RefreshCwIcon className="mr-1.5 h-3 w-3" /> {t("Reload")}
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Network Log */}
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">{t("Network Requests")}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b text-left text-muted-foreground text-xs">
                      <th className="pr-4 pb-2">{t("Time")}</th>
                      <th className="pr-4 pb-2">{t("Method")}</th>
                      <th className="pr-4 pb-2">{t("URL")}</th>
                      <th className="pr-4 pb-2">{t("Status")}</th>
                      <th className="pr-4 pb-2">{t("Size")}</th>
                      <th className="pb-2">{t("Type")}</th>
                    </tr>
                  </thead>
                  <tbody className="font-mono text-xs">
                    {MOCK_NETWORK.map((r) => (
                      <tr key={r.id} className="border-border/50 border-b hover:bg-muted/50">
                        <td className="py-1.5 pr-4 text-muted-foreground">{r.timestamp}</td>
                        <td className="py-1.5 pr-4">
                          <Badge variant={r.method === "GET" ? "secondary" : "default"} className="text-[10px]">
                            {r.method}
                          </Badge>
                        </td>
                        <td className="max-w-xs truncate py-1.5 pr-4">{r.url}</td>
                        <td className="py-1.5 pr-4">
                          <span
                            className={
                              r.status < 300 ? "text-green-500" : r.status < 400 ? "text-yellow-500" : "text-red-500"
                            }
                          >
                            {r.status}
                          </span>
                        </td>
                        <td className="py-1.5 pr-4 text-muted-foreground">{r.size}</td>
                        <td className="py-1.5 text-muted-foreground">{r.type}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </CardContent>
          </Card>

          {/* Console Log */}
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">{t("Console Output")}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="max-h-48 space-y-1 overflow-auto rounded-md bg-black/90 p-3 font-mono text-xs">
                {MOCK_CONSOLE.map((entry) => (
                  <div key={entry.id} className={`${CONSOLE_COLORS[entry.level]}`}>
                    <span className="mr-2 text-muted-foreground">{entry.timestamp}</span>
                    <span className="mr-2">[{entry.level.toUpperCase()}]</span>
                    {entry.message}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </>
      )}

      {activeTab === "devtools" && (
        <>
          {/* Connection */}
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">{t("CDP Connection")}</CardTitle>
              <CardDescription>{t("Connect to a Chrome DevTools Protocol endpoint")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <div className="flex-1">
                  <label className="mb-1 block text-muted-foreground text-xs">{t("Host")}</label>
                  <input
                    value={dtHost}
                    onChange={(e) => setDtHost(e.target.value)}
                    className="w-full rounded-md border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
                <div className="w-24">
                  <label className="mb-1 block text-muted-foreground text-xs">{t("Port")}</label>
                  <input
                    value={dtPort}
                    onChange={(e) => setDtPort(e.target.value)}
                    className="w-full rounded-md border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-1 focus:ring-primary"
                  />
                </div>
                <div className="flex items-end">
                  <Button>
                    <PlayIcon className="mr-1.5 h-4 w-4" /> {t("Connect")}
                  </Button>
                </div>
              </div>
              <Badge variant="outline">{t("Disconnected")}</Badge>
            </CardContent>
          </Card>

          {/* JS Evaluation */}
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">{t("JavaScript Evaluation")}</CardTitle>
              <CardDescription>{t("Execute JavaScript in the connected browser context")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <textarea
                value={jsCode}
                onChange={(e) => setJsCode(e.target.value)}
                rows={5}
                className="w-full resize-y rounded-md border bg-background px-3 py-2 font-mono text-sm focus:outline-none focus:ring-1 focus:ring-primary"
                placeholder="document.querySelectorAll('a').length"
              />
              <div className="flex gap-2">
                <Button onClick={() => setJsOutput(`> ${jsCode}\n← (result will appear when connected)`)} size="sm">
                  <CodeIcon className="mr-1.5 h-3 w-3" /> {t("Evaluate")}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setJsCode("");
                    setJsOutput("");
                  }}
                >
                  {t("Clear")}
                </Button>
              </div>
              {jsOutput && (
                <pre className="max-h-40 overflow-auto rounded-md bg-black/90 p-3 font-mono text-green-400 text-xs">
                  {jsOutput}
                </pre>
              )}
            </CardContent>
          </Card>

          <div className="grid gap-4 md:grid-cols-2">
            {/* Cookies */}
            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <CookieIcon className="h-4 w-4 text-primary" />
                  <CardTitle className="text-sm">{t("Cookies")}</CardTitle>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-2 font-mono text-xs">
                  {MOCK_COOKIES.map((c) => (
                    <div key={c.name} className="space-y-1 rounded border p-2">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-primary">{c.name}</span>
                        <div className="flex gap-1">
                          {c.secure && (
                            <Badge variant="default" className="h-4 text-[8px]">
                              Secure
                            </Badge>
                          )}
                          {c.httpOnly && (
                            <Badge variant="secondary" className="h-4 text-[8px]">
                              HttpOnly
                            </Badge>
                          )}
                          <Badge variant="outline" className="h-4 text-[8px]">
                            {c.sameSite}
                          </Badge>
                        </div>
                      </div>
                      <div className="text-muted-foreground">{c.value}</div>
                      <div className="text-muted-foreground">
                        {c.domain}
                        {c.path}
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Security + Device Emulation */}
            <div className="space-y-4">
              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <ShieldCheckIcon className="h-4 w-4 text-primary" />
                    <CardTitle className="text-sm">{t("Security State")}</CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t("Protocol")}</span>
                    <span>TLS 1.3</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t("Certificate")}</span>
                    <Badge variant="default" className="text-[10px]">
                      {t("Valid")}
                    </Badge>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t("HSTS")}</span>
                    <Badge variant="secondary" className="text-[10px]">
                      {t("Enabled")}
                    </Badge>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">{t("Mixed Content")}</span>
                    <Badge variant="outline" className="text-[10px]">
                      {t("None")}
                    </Badge>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <SmartphoneIcon className="h-4 w-4 text-primary" />
                    <CardTitle className="text-sm">{t("Device Emulation")}</CardTitle>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-2 gap-1.5">
                    {DEVICE_PRESETS.map((d) => (
                      <button
                        key={d.name}
                        className="rounded border px-2 py-1.5 text-left text-xs transition-colors hover:bg-accent hover:text-accent-foreground"
                      >
                        <div className="font-medium">{d.name}</div>
                        <div className="text-muted-foreground">
                          {d.width}x{d.height} @{d.scale}x
                        </div>
                      </button>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
