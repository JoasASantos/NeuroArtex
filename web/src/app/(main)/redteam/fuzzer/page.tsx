"use client";
import { useState } from "react";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Plus } from "lucide-react";

const protocols = ["REST", "GraphQL", "gRPC"];
const mutations = ["Field Removal", "Type Swap", "Boundary Values", "Unicode", "Null Bytes", "Overflow", "SQLi", "XSS", "SSTI", "Command Injection", "Path Traversal", "SSRF", "Parameter Pollution", "Mass Assignment"];
const mockEndpoints = [
  { path: "POST /api/users", tested: 47, vulns: 2, coverage: 85 },
  { path: "PUT /api/users/:id", tested: 38, vulns: 1, coverage: 72 },
  { path: "GET /api/admin/config", tested: 23, vulns: 3, coverage: 91 },
  { path: "POST /api/auth/login", tested: 56, vulns: 0, coverage: 95 },
  { path: "DELETE /api/sessions/:id", tested: 12, vulns: 1, coverage: 60 },
];

export default function APIFuzzerPage() {
  const [protocol, setProtocol] = useState("REST");
  const [targetOpen, setTargetOpen] = useState(false);
  const [newTarget, setNewTarget] = useState({ url: "", method: "GET", schema: "", authHeader: "" });
  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div><h1 className="text-2xl font-bold">API Fuzzer</h1><p className="text-sm text-muted-foreground mt-1">Schema-aware fuzzing with mutation strategies and injection payloads</p></div>
        <div className="flex gap-2">
          <Dialog open={targetOpen} onOpenChange={setTargetOpen}>
            <DialogTrigger asChild>
              <Button variant="outline"><Plus className="mr-2 h-4 w-4" />New Target</Button>
            </DialogTrigger>
            <DialogContent className="sm:max-w-md">
              <DialogHeader><DialogTitle>New Fuzz Target</DialogTitle></DialogHeader>
              <div className="grid gap-4 py-4">
                <div className="grid gap-2"><Label>Target URL</Label><Input placeholder="https://api.target.com/v1/users" value={newTarget.url} onChange={(e) => setNewTarget({ ...newTarget, url: e.target.value })} /></div>
                <div className="grid gap-2"><Label>HTTP Method</Label>
                  <Select value={newTarget.method} onValueChange={(v) => setNewTarget({ ...newTarget, method: v })}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>{["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => <SelectItem key={m} value={m}>{m}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div className="grid gap-2"><Label>OpenAPI Schema URL</Label><Input placeholder="https://api.target.com/swagger.json" value={newTarget.schema} onChange={(e) => setNewTarget({ ...newTarget, schema: e.target.value })} /></div>
                <div className="grid gap-2"><Label>Authorization Header</Label><Input placeholder="Bearer eyJ..." value={newTarget.authHeader} onChange={(e) => setNewTarget({ ...newTarget, authHeader: e.target.value })} /></div>
                <Button onClick={() => { console.log("New fuzz target:", newTarget); setTargetOpen(false); setNewTarget({ url: "", method: "GET", schema: "", authHeader: "" }); }}>Add Target</Button>
              </div>
            </DialogContent>
          </Dialog>
          <button className="px-4 py-2 bg-destructive text-destructive-foreground rounded-md text-sm">Start Fuzzing</button>
        </div>
      </div>
      <div className="grid grid-cols-4 gap-3">
        {[{ l: "Endpoints", v: mockEndpoints.length }, { l: "Total Tests", v: 176 }, { l: "Vulns Found", v: 7 }, { l: "Avg Coverage", v: "80.6%" }].map(s => (
          <div key={s.l} className="border rounded-lg p-3 text-center"><div className="text-xl font-bold">{s.v}</div><div className="text-xs text-muted-foreground">{s.l}</div></div>
        ))}
      </div>
      <div className="grid grid-cols-3 gap-4">
        <div className="border rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-medium">Configuration</h3>
          <div><label className="text-xs text-muted-foreground block mb-1">OpenAPI/Swagger URL</label><input className="w-full border rounded px-3 py-1.5 text-sm bg-background" placeholder="https://api.target.com/swagger.json" /></div>
          <div><label className="text-xs text-muted-foreground block mb-1">Protocol</label>
            <div className="flex gap-2">{protocols.map(p => <button key={p} onClick={() => setProtocol(p)} className={`px-3 py-1 text-xs rounded ${protocol === p ? "bg-primary text-primary-foreground" : "bg-muted"}`}>{p}</button>)}</div></div>
          <div><label className="text-xs text-muted-foreground block mb-1">Mutation Strategies</label>
            <div className="flex flex-wrap gap-1">{mutations.map(m => <span key={m} className="px-1.5 py-0.5 bg-muted text-xs rounded">{m}</span>)}</div></div>
          <div><label className="text-xs text-muted-foreground block mb-1">Rate Limit (req/sec)</label><input className="w-full border rounded px-3 py-1.5 text-sm bg-background" type="number" defaultValue={50} /></div>
        </div>
        <div className="col-span-2 border rounded-lg p-4">
          <h3 className="text-sm font-medium mb-3">Endpoint Coverage</h3>
          <table className="w-full text-sm">
            <thead className="bg-muted/50"><tr><th className="text-left p-2">Endpoint</th><th className="text-left p-2">Tests</th><th className="text-left p-2">Vulns</th><th className="text-left p-2">Coverage</th></tr></thead>
            <tbody>{mockEndpoints.map((e, i) => (
              <tr key={i} className="border-t"><td className="p-2 font-mono text-xs">{e.path}</td><td className="p-2">{e.tested}</td>
                <td className="p-2">{e.vulns > 0 ? <span className="text-red-500 font-medium">{e.vulns}</span> : <span className="text-green-500">0</span>}</td>
                <td className="p-2"><div className="flex items-center gap-2"><div className="flex-1 h-1.5 bg-muted rounded-full"><div className="h-full bg-primary rounded-full" style={{width:`${e.coverage}%`}} /></div><span className="text-xs">{e.coverage}%</span></div></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
