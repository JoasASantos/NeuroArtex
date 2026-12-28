"use client";
const exploits = [
  { name: "Privileged Container Escape", target: "Docker", cve: "N/A", technique: "Mount /host, chroot", risk: "critical" },
  { name: "CVE-2024-21626 (Leaky Vessels)", target: "runc", cve: "CVE-2024-21626", technique: "Working dir fd leak", risk: "critical" },
  { name: "CVE-2022-0185", target: "Kernel", cve: "CVE-2022-0185", technique: "File system context heap overflow", risk: "critical" },
  { name: "RBAC Abuse", target: "Kubernetes", cve: "N/A", technique: "Cluster-admin escalation", risk: "high" },
  { name: "Service Account Token Theft", target: "Kubernetes", cve: "N/A", technique: "Mount SA token, API access", risk: "high" },
  { name: "etcd Dumping", target: "Kubernetes", cve: "N/A", technique: "Direct etcd read (port 2379)", risk: "critical" },
  { name: "Pod-to-Pod Lateral", target: "Kubernetes", cve: "N/A", technique: "Network policy bypass", risk: "high" },
  { name: "Dangerous Capabilities", target: "Docker", cve: "N/A", technique: "SYS_ADMIN, SYS_PTRACE abuse", risk: "high" },
  { name: "CGroup Escape", target: "Docker", cve: "N/A", technique: "Notify on release + agent", risk: "critical" },
];

export default function ContainerExploitPage() {
  return (
    <div className="p-6 space-y-6">
      <div><h1 className="text-2xl font-bold">Container & K8s Exploitation</h1><p className="text-sm text-muted-foreground mt-1">Container escape, RBAC abuse, service account theft, etcd dumping, lateral movement</p></div>
      <div className="grid grid-cols-3 gap-3">
        {[{ l: "Docker Exploits", v: 4 }, { l: "Kubernetes Exploits", v: 4 }, { l: "Kernel Exploits", v: 1 }].map(s => (
          <div key={s.l} className="border rounded-lg p-3 text-center"><div className="text-xl font-bold">{s.v}</div><div className="text-xs text-muted-foreground">{s.l}</div></div>
        ))}
      </div>
      <div className="border rounded-lg overflow-hidden"><table className="w-full text-sm">
        <thead className="bg-muted/50"><tr><th className="text-left p-3">Exploit</th><th className="text-left p-3">Target</th><th className="text-left p-3">CVE</th><th className="text-left p-3">Technique</th><th className="text-left p-3">Risk</th></tr></thead>
        <tbody>{exploits.map(e => <tr key={e.name} className="border-t"><td className="p-3 font-medium">{e.name}</td><td className="p-3">{e.target}</td>
          <td className="p-3 font-mono text-xs">{e.cve}</td><td className="p-3 text-muted-foreground text-xs">{e.technique}</td>
          <td className="p-3"><span className={`px-2 py-0.5 rounded text-xs font-medium ${e.risk==="critical"?"bg-red-500/10 text-red-500":"bg-orange-500/10 text-orange-500"}`}>{e.risk}</span></td></tr>)}</tbody>
      </table></div>
    </div>
  );
}
