"use client";

import { useState } from "react";
import {
  Sparkles,
  Users,
  ArrowUpDown,
  Star,
  TrendingUp,
  DollarSign,
  Search,
  Zap,
  Clock,
  BarChart3,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectTrigger,
  SelectValue,
  SelectContent,
  SelectItem,
} from "@/components/ui/select";
import {
  Tabs,
  TabsList,
  TabsTrigger,
  TabsContent,
} from "@/components/ui/tabs";
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from "@/components/ui/table";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Separator } from "@/components/ui/separator";

const providerColors: Record<string, string> = {
  anthropic: "bg-orange-100 text-orange-800",
  openai: "bg-green-100 text-green-800",
  google: "bg-blue-100 text-blue-800",
  deepseek: "bg-purple-100 text-purple-800",
};

const workerTypeColors: Record<string, string> = {
  recon: "bg-blue-100 text-blue-800",
  exploit: "bg-red-100 text-red-800",
  c2: "bg-purple-100 text-purple-800",
  mobile: "bg-green-100 text-green-800",
  reporting: "bg-gray-100 text-gray-800",
  analysis: "bg-amber-100 text-amber-800",
};

interface ModelProfile {
  model: string;
  provider: string;
  reasoning: number;
  codeGen: number;
  creativity: number;
  speed: number;
  cost: number;
  strengths: string[];
  weaknesses: string[];
  totalTasks: number;
  successRate: number;
  avgQuality: number;
}

interface LiveWorker {
  id: string;
  type: string;
  currentTask: string;
  currentModel: string;
  provider: string;
  autoSelected: boolean;
  qualityScore: number;
  latency: string;
}

interface ModelOverride {
  workerType: string;
  model: string;
  setBy: string;
  reason: string;
}

const modelProfiles: ModelProfile[] = [
  {
    model: "claude-opus-5-6",
    provider: "anthropic",
    reasoning: 5,
    codeGen: 4,
    creativity: 5,
    speed: 2,
    cost: 5,
    strengths: ["reasoning", "creativity", "analysis", "long_context"],
    weaknesses: ["speed", "cost"],
    totalTasks: 342,
    successRate: 96.2,
    avgQuality: 4.7,
  },
  {
    model: "claude-sonnet-5-6",
    provider: "anthropic",
    reasoning: 4,
    codeGen: 5,
    creativity: 4,
    speed: 3,
    cost: 3,
    strengths: ["code_generation", "reasoning", "creativity"],
    weaknesses: [],
    totalTasks: 891,
    successRate: 94.8,
    avgQuality: 4.4,
  },
  {
    model: "claude-fable-5-2",
    provider: "anthropic",
    reasoning: 4,
    codeGen: 4,
    creativity: 5,
    speed: 3,
    cost: 4,
    strengths: ["creativity", "reasoning", "code_generation"],
    weaknesses: ["cost"],
    totalTasks: 156,
    successRate: 93.1,
    avgQuality: 4.3,
  },
  {
    model: "claude-haiku-5-5",
    provider: "anthropic",
    reasoning: 2,
    codeGen: 3,
    creativity: 2,
    speed: 5,
    cost: 1,
    strengths: ["speed", "cost"],
    weaknesses: ["reasoning", "creativity"],
    totalTasks: 2103,
    successRate: 87.3,
    avgQuality: 3.5,
  },
  {
    model: "gpt-4.1",
    provider: "openai",
    reasoning: 4,
    codeGen: 4,
    creativity: 3,
    speed: 3,
    cost: 4,
    strengths: ["reasoning", "code_generation"],
    weaknesses: ["cost"],
    totalTasks: 234,
    successRate: 93.5,
    avgQuality: 4.2,
  },
  {
    model: "gpt-4o",
    provider: "openai",
    reasoning: 3,
    codeGen: 4,
    creativity: 3,
    speed: 4,
    cost: 3,
    strengths: ["code_generation", "speed"],
    weaknesses: [],
    totalTasks: 567,
    successRate: 91.2,
    avgQuality: 4.0,
  },
  {
    model: "gpt-4o-mini",
    provider: "openai",
    reasoning: 2,
    codeGen: 3,
    creativity: 2,
    speed: 5,
    cost: 1,
    strengths: ["speed", "cost"],
    weaknesses: ["reasoning", "creativity"],
    totalTasks: 1456,
    successRate: 85.7,
    avgQuality: 3.3,
  },
  {
    model: "o3",
    provider: "openai",
    reasoning: 5,
    codeGen: 3,
    creativity: 3,
    speed: 1,
    cost: 5,
    strengths: ["reasoning"],
    weaknesses: ["speed", "cost", "creativity"],
    totalTasks: 89,
    successRate: 97.8,
    avgQuality: 4.8,
  },
  {
    model: "gemini-2.5-pro",
    provider: "google",
    reasoning: 4,
    codeGen: 4,
    creativity: 3,
    speed: 3,
    cost: 3,
    strengths: ["reasoning", "code_generation"],
    weaknesses: [],
    totalTasks: 312,
    successRate: 90.4,
    avgQuality: 4.1,
  },
  {
    model: "gemini-2.5-flash",
    provider: "google",
    reasoning: 2,
    codeGen: 3,
    creativity: 2,
    speed: 5,
    cost: 1,
    strengths: ["speed", "cost"],
    weaknesses: ["reasoning", "creativity"],
    totalTasks: 987,
    successRate: 86.1,
    avgQuality: 3.4,
  },
  {
    model: "deepseek-chat",
    provider: "deepseek",
    reasoning: 3,
    codeGen: 4,
    creativity: 2,
    speed: 4,
    cost: 1,
    strengths: ["code_generation", "speed", "cost"],
    weaknesses: ["creativity"],
    totalTasks: 445,
    successRate: 88.9,
    avgQuality: 3.7,
  },
  {
    model: "deepseek-reasoner",
    provider: "deepseek",
    reasoning: 4,
    codeGen: 4,
    creativity: 2,
    speed: 2,
    cost: 2,
    strengths: ["reasoning", "code_generation"],
    weaknesses: ["creativity"],
    totalTasks: 198,
    successRate: 92.4,
    avgQuality: 4.1,
  },
];

const liveWorkers: LiveWorker[] = [
  {
    id: "wrk-a1b2c3",
    type: "recon",
    currentTask: "Subdomain enumeration on target.com",
    currentModel: "claude-haiku-5-5",
    provider: "anthropic",
    autoSelected: true,
    qualityScore: 3.8,
    latency: "1.2s",
  },
  {
    id: "wrk-d4e5f6",
    type: "exploit",
    currentTask: "SQL injection exploitation on /api/v2/users",
    currentModel: "claude-sonnet-5-6",
    provider: "anthropic",
    autoSelected: true,
    qualityScore: 4.5,
    latency: "3.4s",
  },
  {
    id: "wrk-g7h8i9",
    type: "c2",
    currentTask: "Beacon staging via HTTPS callback",
    currentModel: "claude-opus-5-6",
    provider: "anthropic",
    autoSelected: false,
    qualityScore: 4.9,
    latency: "5.1s",
  },
  {
    id: "wrk-j0k1l2",
    type: "analysis",
    currentTask: "Binary analysis of updater.exe",
    currentModel: "gpt-4.1",
    provider: "openai",
    autoSelected: true,
    qualityScore: 4.2,
    latency: "4.0s",
  },
  {
    id: "wrk-m3n4o5",
    type: "mobile",
    currentTask: "Frida hook injection on banking.apk",
    currentModel: "deepseek-chat",
    provider: "deepseek",
    autoSelected: true,
    qualityScore: 3.6,
    latency: "1.8s",
  },
  {
    id: "wrk-p6q7r8",
    type: "reporting",
    currentTask: "Generating executive summary report",
    currentModel: "claude-haiku-5-5",
    provider: "anthropic",
    autoSelected: true,
    qualityScore: 3.9,
    latency: "0.8s",
  },
];

const activeOverrides: ModelOverride[] = [
  {
    workerType: "c2",
    model: "claude-opus-5-6",
    setBy: "manual",
    reason: "C2 operations require maximum reasoning capability",
  },
  {
    workerType: "exploit",
    model: "claude-sonnet-5-6",
    setBy: "auto",
    reason: "Auto-escalated after 2 failed attempts with Haiku",
  },
];

function RatingBar({ value, max = 5 }: { value: number; max?: number }) {
  return (
    <div className="flex gap-0.5">
      {Array.from({ length: max }, (_, i) => (
        <div
          key={i}
          className={`h-2 w-4 rounded-sm ${i < value ? "bg-orange-500" : "bg-gray-200"}`}
        />
      ))}
    </div>
  );
}

export default function ModelIntelligencePage() {
  const [intelligenceEnabled, setIntelligenceEnabled] = useState(true);
  const [overrideWorkerType, setOverrideWorkerType] = useState("");
  const [overrideModel, setOverrideModel] = useState("");
  const [overrideReason, setOverrideReason] = useState("");

  return (
    <div className="mx-auto max-w-7xl space-y-6 p-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">
            Model Intelligence
          </h1>
          <p className="mt-1 text-muted-foreground">
            AI-powered model selection with runtime override — optional feature
            that enhances worker performance
          </p>
        </div>
        <div className="flex items-center gap-3 rounded-lg border p-3">
          <Label htmlFor="intelligence-toggle" className="text-sm font-medium">
            Smart Model Intelligence
          </Label>
          <Switch
            id="intelligence-toggle"
            checked={intelligenceEnabled}
            onCheckedChange={setIntelligenceEnabled}
          />
          <Badge variant={intelligenceEnabled ? "default" : "secondary"}>
            {intelligenceEnabled ? "Enabled" : "Disabled"}
          </Badge>
        </div>
      </div>

      <div className="grid grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="rounded-lg bg-blue-100 p-2">
                <Users className="h-5 w-5 text-blue-600" />
              </div>
              <div>
                <p className="text-2xl font-bold">{liveWorkers.length}</p>
                <p className="text-sm text-muted-foreground">Active Workers</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="rounded-lg bg-purple-100 p-2">
                <ArrowUpDown className="h-5 w-5 text-purple-600" />
              </div>
              <div>
                <p className="text-2xl font-bold">{activeOverrides.length}</p>
                <p className="text-sm text-muted-foreground">
                  Model Overrides
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="rounded-lg bg-yellow-100 p-2">
                <Star className="h-5 w-5 text-yellow-600" />
              </div>
              <div>
                <p className="text-2xl font-bold">4.2/5</p>
                <p className="text-sm text-muted-foreground">
                  Avg Quality Score
                </p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="rounded-lg bg-green-100 p-2">
                <DollarSign className="h-5 w-5 text-green-600" />
              </div>
              <div>
                <p className="text-2xl font-bold">23%</p>
                <p className="text-sm text-muted-foreground">Cost Savings</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <Tabs defaultValue="live">
        <TabsList>
          <TabsTrigger value="live">Live Workers</TabsTrigger>
          <TabsTrigger value="profiles">Model Profiles</TabsTrigger>
          <TabsTrigger value="overrides">Override</TabsTrigger>
          <TabsTrigger value="analytics">Analytics</TabsTrigger>
        </TabsList>

        <TabsContent value="live" className="space-y-4">
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Worker ID</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Current Task</TableHead>
                    <TableHead>Model</TableHead>
                    <TableHead className="text-center">Auto</TableHead>
                    <TableHead className="text-center">Quality</TableHead>
                    <TableHead className="text-center">Latency</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {liveWorkers.map((worker) => (
                    <TableRow key={worker.id}>
                      <TableCell className="font-mono text-sm">
                        {worker.id}
                      </TableCell>
                      <TableCell>
                        <Badge className={workerTypeColors[worker.type]}>
                          {worker.type}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[280px] truncate text-sm">
                        {worker.currentTask}
                      </TableCell>
                      <TableCell>
                        <Badge className={providerColors[worker.provider]}>
                          {worker.currentModel}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-center">
                        {worker.autoSelected ? (
                          <Badge variant="secondary" className="text-xs">
                            auto
                          </Badge>
                        ) : (
                          <Badge
                            variant="outline"
                            className="border-orange-300 text-xs text-orange-700"
                          >
                            manual
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-center">
                        <span
                          className={
                            worker.qualityScore >= 4.5
                              ? "font-medium text-green-600"
                              : worker.qualityScore >= 3.5
                                ? "text-yellow-600"
                                : "text-red-500"
                          }
                        >
                          {worker.qualityScore}
                        </span>
                      </TableCell>
                      <TableCell className="text-center text-sm">
                        {worker.latency}
                      </TableCell>
                      <TableCell className="text-right">
                        <Dialog>
                          <DialogTrigger asChild>
                            <Button variant="outline" size="sm">
                              <ArrowUpDown className="mr-1 h-3 w-3" />
                              Override
                            </Button>
                          </DialogTrigger>
                          <DialogContent>
                            <DialogHeader>
                              <DialogTitle>
                                Override Model for {worker.id}
                              </DialogTitle>
                            </DialogHeader>
                            <div className="space-y-4">
                              <div className="space-y-2">
                                <Label>Current Model</Label>
                                <p className="text-sm text-muted-foreground">
                                  {worker.currentModel} ({worker.provider})
                                </p>
                              </div>
                              <div className="space-y-2">
                                <Label>New Model</Label>
                                <Select>
                                  <SelectTrigger>
                                    <SelectValue placeholder="Select model" />
                                  </SelectTrigger>
                                  <SelectContent>
                                    <SelectItem value="claude-opus-5-6">
                                      Anthropic — claude-opus-5-6
                                    </SelectItem>
                                    <SelectItem value="claude-sonnet-5-6">
                                      Anthropic — claude-sonnet-5-6
                                    </SelectItem>
                                    <SelectItem value="claude-fable-5-2">
                                      Anthropic — claude-fable-5-2
                                    </SelectItem>
                                    <SelectItem value="claude-haiku-5-5">
                                      Anthropic — claude-haiku-5-5
                                    </SelectItem>
                                    <SelectItem value="gpt-4.1">
                                      OpenAI — gpt-4.1
                                    </SelectItem>
                                    <SelectItem value="gpt-4o">
                                      OpenAI — gpt-4o
                                    </SelectItem>
                                    <SelectItem value="o3">
                                      OpenAI — o3
                                    </SelectItem>
                                    <SelectItem value="gemini-2.5-pro">
                                      Google — gemini-2.5-pro
                                    </SelectItem>
                                    <SelectItem value="deepseek-reasoner">
                                      DeepSeek — deepseek-reasoner
                                    </SelectItem>
                                  </SelectContent>
                                </Select>
                              </div>
                              <div className="space-y-2">
                                <Label>Reason</Label>
                                <Input placeholder="Why override this model?" />
                              </div>
                              <Button className="w-full">Apply Override</Button>
                            </div>
                          </DialogContent>
                        </Dialog>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="profiles" className="space-y-4">
          <div className="grid grid-cols-3 gap-4">
            {modelProfiles.map((profile) => (
              <Card key={profile.model}>
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-sm font-medium">
                      {profile.model}
                    </CardTitle>
                    <Badge className={providerColors[profile.provider]}>
                      {profile.provider}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-muted-foreground">
                        Reasoning
                      </span>
                      <RatingBar value={profile.reasoning} />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-muted-foreground">
                        Code Gen
                      </span>
                      <RatingBar value={profile.codeGen} />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-muted-foreground">
                        Creativity
                      </span>
                      <RatingBar value={profile.creativity} />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-muted-foreground">
                        Speed
                      </span>
                      <RatingBar value={profile.speed} />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-muted-foreground">
                        Cost
                      </span>
                      <RatingBar value={profile.cost} />
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-1">
                    {profile.strengths.map((s) => (
                      <Badge
                        key={s}
                        variant="secondary"
                        className="bg-green-100 text-xs text-green-800"
                      >
                        {s}
                      </Badge>
                    ))}
                    {profile.weaknesses.map((w) => (
                      <Badge
                        key={w}
                        variant="secondary"
                        className="bg-red-100 text-xs text-red-800"
                      >
                        {w}
                      </Badge>
                    ))}
                  </div>

                  <Separator />
                  <div className="grid grid-cols-3 gap-2 text-center text-xs">
                    <div>
                      <p className="font-medium">{profile.totalTasks}</p>
                      <p className="text-muted-foreground">Tasks</p>
                    </div>
                    <div>
                      <p className="font-medium">{profile.successRate}%</p>
                      <p className="text-muted-foreground">Success</p>
                    </div>
                    <div>
                      <p className="font-medium">{profile.avgQuality}</p>
                      <p className="text-muted-foreground">Quality</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="overrides" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Active Overrides</CardTitle>
              <CardDescription>
                Overrides take effect immediately on the next task dispatched to
                this worker type
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Worker Type</TableHead>
                    <TableHead>Override Model</TableHead>
                    <TableHead>Set By</TableHead>
                    <TableHead>Reason</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {activeOverrides.map((override) => (
                    <TableRow key={override.workerType}>
                      <TableCell>
                        <Badge className={workerTypeColors[override.workerType]}>
                          {override.workerType}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-sm">
                        {override.model}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant={
                            override.setBy === "manual" ? "outline" : "secondary"
                          }
                        >
                          {override.setBy}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-[300px] text-sm">
                        {override.reason}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="outline"
                          size="sm"
                          className="text-red-600"
                        >
                          Clear
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Add Override</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-end gap-3">
                <div className="flex-1 space-y-2">
                  <Label>Worker Type</Label>
                  <Select
                    value={overrideWorkerType}
                    onValueChange={setOverrideWorkerType}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder="Select worker type" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="recon">Recon</SelectItem>
                      <SelectItem value="exploit">Exploit</SelectItem>
                      <SelectItem value="c2">C2</SelectItem>
                      <SelectItem value="mobile">Mobile</SelectItem>
                      <SelectItem value="analysis">Analysis</SelectItem>
                      <SelectItem value="reporting">Reporting</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex-1 space-y-2">
                  <Label>Model</Label>
                  <Select
                    value={overrideModel}
                    onValueChange={setOverrideModel}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder="Select model" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="claude-opus-5-6">
                        claude-opus-5-6
                      </SelectItem>
                      <SelectItem value="claude-sonnet-5-6">
                        claude-sonnet-5-6
                      </SelectItem>
                      <SelectItem value="claude-haiku-5-5">
                        claude-haiku-5-5
                      </SelectItem>
                      <SelectItem value="gpt-4.1">gpt-4.1</SelectItem>
                      <SelectItem value="gpt-4o">gpt-4o</SelectItem>
                      <SelectItem value="o3">o3</SelectItem>
                      <SelectItem value="gemini-2.5-pro">
                        gemini-2.5-pro
                      </SelectItem>
                      <SelectItem value="deepseek-reasoner">
                        deepseek-reasoner
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex-1 space-y-2">
                  <Label>Reason</Label>
                  <Input
                    placeholder="Why override?"
                    value={overrideReason}
                    onChange={(e) => setOverrideReason(e.target.value)}
                  />
                </div>
                <Button>Set Override</Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="analytics" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Performance Comparison</CardTitle>
              <CardDescription>
                Aggregated metrics across all tasks
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Model</TableHead>
                    <TableHead className="text-center">Tasks</TableHead>
                    <TableHead className="text-center">Success Rate</TableHead>
                    <TableHead className="text-center">Avg Quality</TableHead>
                    <TableHead className="text-center">Avg Latency</TableHead>
                    <TableHead className="text-center">Avg Tokens</TableHead>
                    <TableHead className="text-center">
                      Cost Efficiency
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {modelProfiles
                    .sort((a, b) => b.avgQuality - a.avgQuality)
                    .map((p) => {
                      const efficiency = Math.round(
                        (p.avgQuality * p.successRate) / (p.cost * 20),
                      );
                      return (
                        <TableRow key={p.model}>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-sm">
                                {p.model}
                              </span>
                              <Badge
                                className={`text-xs ${providerColors[p.provider]}`}
                              >
                                {p.provider}
                              </Badge>
                            </div>
                          </TableCell>
                          <TableCell className="text-center">
                            {p.totalTasks}
                          </TableCell>
                          <TableCell className="text-center">
                            <span
                              className={
                                p.successRate >= 95
                                  ? "text-green-600"
                                  : p.successRate >= 90
                                    ? "text-yellow-600"
                                    : "text-red-500"
                              }
                            >
                              {p.successRate}%
                            </span>
                          </TableCell>
                          <TableCell className="text-center">
                            {p.avgQuality}/5
                          </TableCell>
                          <TableCell className="text-center">
                            {p.speed <= 2
                              ? "4-6s"
                              : p.speed <= 3
                                ? "2-4s"
                                : "0.5-2s"}
                          </TableCell>
                          <TableCell className="text-center">
                            {p.cost >= 4
                              ? "~8K"
                              : p.cost >= 3
                                ? "~4K"
                                : "~1.5K"}
                          </TableCell>
                          <TableCell className="text-center">
                            <Badge
                              variant="secondary"
                              className={
                                efficiency >= 80
                                  ? "bg-green-100 text-green-800"
                                  : efficiency >= 50
                                    ? "bg-yellow-100 text-yellow-800"
                                    : "bg-red-100 text-red-800"
                              }
                            >
                              {efficiency}
                            </Badge>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 gap-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Sparkles className="h-5 w-5 text-yellow-500" />
                  Recommendations
                </CardTitle>
                <CardDescription>
                  Based on recent performance, consider these changes
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex items-start gap-3 rounded-lg border p-3">
                  <TrendingUp className="mt-0.5 h-5 w-5 text-green-500" />
                  <div>
                    <p className="text-sm font-medium">
                      Switch Recon Worker from Haiku to Sonnet
                    </p>
                    <p className="text-sm text-muted-foreground">
                      15% quality improvement for 2x cost — subdomain
                      enumeration tasks show better coverage with reasoning
                      capability
                    </p>
                  </div>
                </div>
                <div className="flex items-start gap-3 rounded-lg border p-3">
                  <Zap className="mt-0.5 h-5 w-5 text-blue-500" />
                  <div>
                    <p className="text-sm font-medium">
                      Use DeepSeek-Chat for Reporting tasks
                    </p>
                    <p className="text-sm text-muted-foreground">
                      70% cost reduction with comparable quality — report
                      generation is well within DeepSeek capabilities
                    </p>
                  </div>
                </div>
                <div className="flex items-start gap-3 rounded-lg border p-3">
                  <Clock className="mt-0.5 h-5 w-5 text-orange-500" />
                  <div>
                    <p className="text-sm font-medium">
                      Escalate C2 Worker to o3 for complex operations
                    </p>
                    <p className="text-sm text-muted-foreground">
                      C2 operations requiring multi-step reasoning show 12%
                      higher success rate with o3 vs Opus in the last 30 tasks
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
