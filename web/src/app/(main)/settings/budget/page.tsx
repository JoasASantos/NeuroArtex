"use client"

import { useState } from "react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { AlertTriangle, CheckCircle, DollarSign, Pause, Play, Plus, TrendingDown } from "lucide-react"

const mockEngagements = [
  {
    id: "eng-001",
    name: "Perimeter Recon",
    target: "acme.com",
    budget: 50.0,
    spent: 32.5,
    paused: false,
    onExhausted: "fallback",
    fallbackModel: "claude-haiku-5-5",
    models: [
      { model: "claude-sonnet-5-6", inputTokens: 2_450_000, outputTokens: 890_000, cost: 20.7 },
      { model: "claude-haiku-5-5", inputTokens: 1_200_000, outputTokens: 450_000, cost: 2.76 },
      { model: "gpt-4o-mini", inputTokens: 3_100_000, outputTokens: 1_600_000, cost: 1.43 },
      { model: "deepseek-chat", inputTokens: 5_000_000, outputTokens: 2_800_000, cost: 4.43 },
    ],
    workers: { recon: 18.2, exploit: 8.5, report: 3.62, code_audit: 2.18 },
  },
  {
    id: "eng-002",
    name: "Acme API Auth & Injection",
    target: "api.acme.com",
    budget: 25.0,
    spent: 23.0,
    paused: false,
    onExhausted: "pause",
    fallbackModel: "",
    models: [
      { model: "claude-opus-5-6", inputTokens: 180_000, outputTokens: 95_000, cost: 9.83 },
      { model: "claude-sonnet-5-6", inputTokens: 1_800_000, outputTokens: 650_000, cost: 15.15 },
    ],
    workers: { exploit: 14.5, recon: 5.2, report: 1.8 },
  },
]

export default function BudgetPage() {
  const [engagements] = useState(mockEngagements)
  const [selectedId, setSelectedId] = useState("eng-001")
  const [budgetEnabled, setBudgetEnabled] = useState(true)
  const [budgetOpen, setBudgetOpen] = useState(false)
  const [newBudget, setNewBudget] = useState({ maxUsd: "50", perAgent: "10", warnPct: "80", onExhausted: "pause" })

  const selected = engagements.find((e) => e.id === selectedId) ?? engagements[0]
  const pctUsed = (selected.spent / selected.budget) * 100
  const isWarning = pctUsed >= 80
  const remaining = selected.budget - selected.spent

  return (
    <div className="space-y-6 p-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Budget Management</h1>
          <p className="text-muted-foreground">
            Set spending limits per engagement — pause or fallback when budget is exhausted
          </p>
        </div>
        <div className="flex items-center gap-3">
          <Dialog open={budgetOpen} onOpenChange={setBudgetOpen}>
            <DialogTrigger asChild>
              <Button variant="outline" size="sm"><Plus className="mr-2 h-4 w-4" />Set Budget</Button>
            </DialogTrigger>
            <DialogContent className="sm:max-w-md">
              <DialogHeader><DialogTitle>Set Engagement Budget</DialogTitle></DialogHeader>
              <div className="grid gap-4 py-4">
                <div className="grid gap-2"><Label>Max Budget (USD)</Label><Input type="number" placeholder="50.00" value={newBudget.maxUsd} onChange={(e) => setNewBudget({ ...newBudget, maxUsd: e.target.value })} /></div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="grid gap-2"><Label>Per-Agent Limit (USD)</Label><Input type="number" placeholder="10.00" value={newBudget.perAgent} onChange={(e) => setNewBudget({ ...newBudget, perAgent: e.target.value })} /></div>
                  <div className="grid gap-2"><Label>Warning at %</Label><Input type="number" placeholder="80" value={newBudget.warnPct} onChange={(e) => setNewBudget({ ...newBudget, warnPct: e.target.value })} /></div>
                </div>
                <div className="grid gap-2"><Label>On Budget Exhausted</Label>
                  <Select value={newBudget.onExhausted} onValueChange={(v) => setNewBudget({ ...newBudget, onExhausted: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="pause">Pause Tests</SelectItem>
                      <SelectItem value="fallback">Switch to Fallback Model</SelectItem>
                      <SelectItem value="notify">Notify Only</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button onClick={() => { console.log("Set budget:", newBudget); setBudgetOpen(false); }}>Apply Budget</Button>
              </div>
            </DialogContent>
          </Dialog>
          <Label htmlFor="budget-toggle">Enable Budget Control</Label>
          <Switch id="budget-toggle" checked={budgetEnabled} onCheckedChange={setBudgetEnabled} />
        </div>
      </div>

      <div className="grid grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2">
              <DollarSign className="h-5 w-5 text-green-600" />
              <div>
                <p className="text-2xl font-bold">${selected.budget.toFixed(2)}</p>
                <p className="text-xs text-muted-foreground">Total Budget</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2">
              <TrendingDown className="h-5 w-5 text-orange-500" />
              <div>
                <p className="text-2xl font-bold">${selected.spent.toFixed(2)}</p>
                <p className="text-xs text-muted-foreground">Spent</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2">
              {isWarning ? (
                <AlertTriangle className="h-5 w-5 text-red-500" />
              ) : (
                <CheckCircle className="h-5 w-5 text-green-500" />
              )}
              <div>
                <p className="text-2xl font-bold">${remaining.toFixed(2)}</p>
                <p className="text-xs text-muted-foreground">Remaining</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2">
              <div
                className="h-5 w-5 rounded-full"
                style={{
                  background: `conic-gradient(${isWarning ? "#ef4444" : "#22c55e"} ${pctUsed * 3.6}deg, #e5e7eb ${pctUsed * 3.6}deg)`,
                }}
              />
              <div>
                <p className="text-2xl font-bold">{pctUsed.toFixed(1)}%</p>
                <p className="text-xs text-muted-foreground">Used</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-3 gap-6">
        <div className="col-span-2 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Engagement Budget</CardTitle>
              <CardDescription>Select an engagement and view spending breakdown by model</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-4">
                <div className="flex-1">
                  <Label>Engagement</Label>
                  <Select value={selectedId} onValueChange={setSelectedId}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {engagements.map((e) => (
                        <SelectItem key={e.id} value={e.id}>
                          {e.name} — {e.target}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-end gap-2">
                  {selected.paused ? (
                    <Button variant="outline" size="sm">
                      <Play className="mr-1 h-4 w-4" /> Resume
                    </Button>
                  ) : (
                    <Button variant="outline" size="sm">
                      <Pause className="mr-1 h-4 w-4" /> Pause
                    </Button>
                  )}
                </div>
              </div>

              <div className="h-3 w-full overflow-hidden rounded-full bg-gray-200">
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${Math.min(pctUsed, 100)}%`,
                    backgroundColor: pctUsed >= 90 ? "#ef4444" : pctUsed >= 80 ? "#f59e0b" : "#22c55e",
                  }}
                />
              </div>

              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Model</TableHead>
                    <TableHead>Input Tokens</TableHead>
                    <TableHead>Output Tokens</TableHead>
                    <TableHead>Cost</TableHead>
                    <TableHead>% of Budget</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {selected.models.map((m) => (
                    <TableRow key={m.model}>
                      <TableCell className="font-medium">{m.model}</TableCell>
                      <TableCell>{(m.inputTokens / 1_000_000).toFixed(2)}M</TableCell>
                      <TableCell>{(m.outputTokens / 1_000_000).toFixed(2)}M</TableCell>
                      <TableCell>${m.cost.toFixed(2)}</TableCell>
                      <TableCell>
                        <Badge variant={m.cost / selected.budget > 0.3 ? "destructive" : "secondary"}>
                          {((m.cost / selected.budget) * 100).toFixed(1)}%
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Spending by Worker</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-2">
                {Object.entries(selected.workers).map(([worker, cost]) => (
                  <div key={worker} className="flex items-center gap-3">
                    <span className="w-24 text-sm font-medium capitalize">{worker}</span>
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-gray-200">
                      <div
                        className="h-full rounded-full bg-orange-500"
                        style={{ width: `${(cost / selected.spent) * 100}%` }}
                      />
                    </div>
                    <span className="w-16 text-right text-sm">${cost.toFixed(2)}</span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Budget Configuration</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <Label>Max Budget (USD)</Label>
                <Input type="number" defaultValue={selected.budget} step="5" min="0" />
              </div>
              <div>
                <Label>Warning Threshold (%)</Label>
                <Input type="number" defaultValue="80" min="50" max="99" />
              </div>
              <div>
                <Label>On Budget Exhausted</Label>
                <Select defaultValue={selected.onExhausted}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="pause">Pause Tests</SelectItem>
                    <SelectItem value="fallback">Fallback to Cheaper Model</SelectItem>
                    <SelectItem value="notify">Notify Only</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              {selected.onExhausted === "fallback" && (
                <div>
                  <Label>Fallback Model</Label>
                  <Select defaultValue={selected.fallbackModel}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="claude-haiku-5-5">Claude Haiku 5.5</SelectItem>
                      <SelectItem value="gpt-4o-mini">GPT-4o Mini</SelectItem>
                      <SelectItem value="gemini-2.5-flash">Gemini 2.5 Flash</SelectItem>
                      <SelectItem value="deepseek-chat">DeepSeek Chat</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              )}
              <Separator />
              <Button className="w-full">Save Configuration</Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Model Pricing</CardTitle>
              <CardDescription>Per 1M tokens (USD)</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-1 text-xs">
                {[
                  { m: "Opus 5.6", i: "$15.00", o: "$75.00" },
                  { m: "Sonnet 5.6", i: "$3.00", o: "$15.00" },
                  { m: "Fable 5.2", i: "$5.00", o: "$25.00" },
                  { m: "Haiku 5.5", i: "$0.80", o: "$4.00" },
                  { m: "GPT-4.1", i: "$2.00", o: "$8.00" },
                  { m: "GPT-4o Mini", i: "$0.15", o: "$0.60" },
                  { m: "Gemini Pro", i: "$1.25", o: "$10.00" },
                  { m: "DeepSeek", i: "$0.27", o: "$1.10" },
                ].map((p) => (
                  <div key={p.m} className="flex justify-between">
                    <span>{p.m}</span>
                    <span className="text-muted-foreground">
                      {p.i} / {p.o}
                    </span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  )
}
