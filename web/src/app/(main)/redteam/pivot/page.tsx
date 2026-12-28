"use client";
import { useState } from "react";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Plus } from "lucide-react";

const mockNetwork = [
  { ip: "10.0.1.5", hostname: "WEB01", os: "Windows Server 2019", ports: [80, 443, 3389], value: "medium" },
  { ip: "10.0.1.10", hostname: "SQL01", os: "Windows Server 2016", ports: [1433, 3389], value: "high" },
  { ip: "10.0.1.15", hostname: "DC01", os: "Windows Server 2022", ports: [88, 389, 636, 445], value: "critical" },
  { ip: "10.0.2.5", hostname: "FILE01", os: "Windows Server 2019", ports: [445, 3389], value: "medium" },
  { ip: "10.0.2.10", hostname: "MAIL01", os: "Exchange 2019", ports: [443, 25, 587], value: "high" },
];
const mockPivotPath = [
  { from: "Attacker", to: "WEB01", method: "exploit_cve", protocol: "HTTP" },
  { from: "WEB01", to: "SQL01", method: "credential_reuse", protocol: "SMB" },
  { from: "SQL01", to: "DC01", method: "dcsync", protocol: "DRSUAPI" },
];

export default function AutonomousPivotPage() {
  const [view, setView] = useState<"map"|"routes"|"scan">("map");
  const [routeOpen, setRouteOpen] = useState(false);
  const [newRoute, setNewRoute] = useState({ source: "", destination: "", tunnelType: "ssh", protocol: "" });
  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div><h1 className="text-2xl font-bold">Autonomous Pivoting</h1><p className="text-sm text-muted-foreground mt-1">Automatic network discovery, high-value target identification, and pivot path routing</p></div>
        <div className="flex gap-2">
          <Dialog open={routeOpen} onOpenChange={setRouteOpen}>
            <DialogTrigger asChild>
              <Button variant="outline"><Plus className="mr-2 h-4 w-4" />New Pivot Route</Button>
            </DialogTrigger>
            <DialogContent className="sm:max-w-md">
              <DialogHeader><DialogTitle>New Pivot Route</DialogTitle></DialogHeader>
              <div className="grid gap-4 py-4">
                <div className="grid gap-2"><Label>Source Host</Label><Input placeholder="10.0.1.5 (WEB01)" value={newRoute.source} onChange={(e) => setNewRoute({ ...newRoute, source: e.target.value })} /></div>
                <div className="grid gap-2"><Label>Destination Host</Label><Input placeholder="10.0.1.15 (DC01)" value={newRoute.destination} onChange={(e) => setNewRoute({ ...newRoute, destination: e.target.value })} /></div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="grid gap-2"><Label>Tunnel Type</Label>
                    <Select value={newRoute.tunnelType} onValueChange={(v) => setNewRoute({ ...newRoute, tunnelType: v })}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>{["ssh", "chisel", "ligolo", "socks5", "wireguard", "meterpreter"].map((t) => <SelectItem key={t} value={t}>{t}</SelectItem>)}</SelectContent>
                    </Select>
                  </div>
                  <div className="grid gap-2"><Label>Protocol</Label><Input placeholder="SMB, RDP, WinRM" value={newRoute.protocol} onChange={(e) => setNewRoute({ ...newRoute, protocol: e.target.value })} /></div>
                </div>
                <Button onClick={() => { console.log("New pivot route:", newRoute); setRouteOpen(false); setNewRoute({ source: "", destination: "", tunnelType: "ssh", protocol: "" }); }}>Create Route</Button>
              </div>
            </DialogContent>
          </Dialog>
          <button className="px-4 py-2 bg-destructive text-destructive-foreground rounded-md text-sm">Start Discovery</button>
        </div>
      </div>
      <div className="grid grid-cols-4 gap-3">
        {[{ l: "Hosts Discovered", v: mockNetwork.length }, { l: "High-Value Targets", v: 3 }, { l: "Pivot Routes", v: 2 }, { l: "Subnets", v: 2 }].map(s => (
          <div key={s.l} className="border rounded-lg p-3 text-center"><div className="text-xl font-bold">{s.v}</div><div className="text-xs text-muted-foreground">{s.l}</div></div>
        ))}
      </div>
      <div className="flex gap-2 border-b pb-2">
        {(["map","routes","scan"] as const).map(v => <button key={v} onClick={() => setView(v)} className={`px-3 py-1.5 text-sm rounded-md ${view === v ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted"}`}>{v === "map" ? "Network Map" : v === "routes" ? "Pivot Routes" : "Scan Results"}</button>)}
      </div>
      {view === "map" && (
        <div className="grid grid-cols-5 gap-3">{mockNetwork.map(h => (
          <div key={h.ip} className={`border-2 rounded-lg p-3 ${h.value === "critical" ? "border-red-500 bg-red-500/5" : h.value === "high" ? "border-orange-500 bg-orange-500/5" : "border-border"}`}>
            <div className="font-medium text-sm">{h.hostname}</div>
            <div className="text-xs text-muted-foreground font-mono">{h.ip}</div>
            <div className="text-xs text-muted-foreground mt-1">{h.os}</div>
            <div className="flex flex-wrap gap-1 mt-1">{h.ports.map(p => <span key={p} className="px-1 py-0 bg-muted text-xs rounded">{p}</span>)}</div>
            <span className={`mt-1 inline-block px-1.5 py-0.5 text-xs rounded ${h.value === "critical" ? "bg-red-500/10 text-red-500" : h.value === "high" ? "bg-orange-500/10 text-orange-500" : "bg-muted"}`}>{h.value}</span>
          </div>
        ))}</div>
      )}
      {view === "routes" && (
        <div className="border rounded-lg p-4 space-y-3">{mockPivotPath.map((s, i) => (
          <div key={i} className="flex items-center gap-3 p-3 bg-muted/30 rounded-lg">
            <div className="w-6 h-6 rounded-full bg-primary text-primary-foreground flex items-center justify-center text-xs font-bold">{i+1}</div>
            <div className="flex-1"><div className="text-sm"><span className="font-medium">{s.from}</span> → <span className="font-medium">{s.to}</span></div>
              <div className="text-xs text-muted-foreground"><span className="bg-blue-500/10 text-blue-500 px-1.5 py-0.5 rounded">{s.method}</span><span className="ml-2">{s.protocol}</span></div></div>
          </div>
        ))}</div>
      )}
      {view === "scan" && (
        <div className="border rounded-lg overflow-hidden"><table className="w-full text-sm">
          <thead className="bg-muted/50"><tr><th className="text-left p-3">Host</th><th className="text-left p-3">OS</th><th className="text-left p-3">Ports</th><th className="text-left p-3">Value</th></tr></thead>
          <tbody>{mockNetwork.map(h => <tr key={h.ip} className="border-t"><td className="p-3 font-mono">{h.ip} ({h.hostname})</td><td className="p-3">{h.os}</td><td className="p-3">{h.ports.join(", ")}</td><td className="p-3"><span className={`px-2 py-0.5 rounded text-xs ${h.value==="critical"?"bg-red-500/10 text-red-500":h.value==="high"?"bg-orange-500/10 text-orange-500":"bg-muted"}`}>{h.value}</span></td></tr>)}</tbody>
        </table></div>
      )}
    </div>
  );
}
