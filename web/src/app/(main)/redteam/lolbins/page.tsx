"use client";
const catalog = [
  { name: "certutil.exe", category: "Download", os: "Windows", techniques: ["Download file", "Encode/Decode", "URL cache"], mitre: "T1105" },
  { name: "mshta.exe", category: "Execute", os: "Windows", techniques: ["Execute HTA", "Inline VBScript", "COM scriptlet"], mitre: "T1218.005" },
  { name: "rundll32.exe", category: "Execute", os: "Windows", techniques: ["Execute DLL", "COM object", "JavaScript"], mitre: "T1218.011" },
  { name: "regsvr32.exe", category: "Execute", os: "Windows", techniques: ["Squiblydoo", "COM scriptlet"], mitre: "T1218.010" },
  { name: "wmic.exe", category: "Execute", os: "Windows", techniques: ["Process create", "XSL script"], mitre: "T1218" },
  { name: "bitsadmin.exe", category: "Download", os: "Windows", techniques: ["Download file", "Execute"], mitre: "T1197" },
  { name: "msiexec.exe", category: "Execute", os: "Windows", techniques: ["Install MSI", "Remote MSI"], mitre: "T1218.007" },
  { name: "curl", category: "Download", os: "Linux/macOS", techniques: ["Download file", "POST data", "Upload"], mitre: "T1105" },
  { name: "python", category: "Execute", os: "Linux/macOS", techniques: ["Reverse shell", "File server", "Import exec"], mitre: "T1059.006" },
  { name: "crontab", category: "Persist", os: "Linux", techniques: ["Scheduled task", "Reverse shell"], mitre: "T1053.003" },
];

export default function LOLBinsPage() {
  return (
    <div className="p-6 space-y-6">
      <div><h1 className="text-2xl font-bold">LOLBins / LOLBas Engine</h1><p className="text-sm text-muted-foreground mt-1">Living Off the Land binary catalog with auto-matching by OS and version</p></div>
      <div className="grid grid-cols-4 gap-3">
        {[{ l: "Windows", v: 7 }, { l: "Linux", v: 2 }, { l: "macOS", v: 1 }, { l: "Total Techniques", v: 24 }].map(s => (
          <div key={s.l} className="border rounded-lg p-3 text-center"><div className="text-xl font-bold">{s.v}</div><div className="text-xs text-muted-foreground">{s.l}</div></div>
        ))}
      </div>
      <div className="border rounded-lg overflow-hidden"><table className="w-full text-sm">
        <thead className="bg-muted/50"><tr><th className="text-left p-3">Binary</th><th className="text-left p-3">Category</th><th className="text-left p-3">OS</th><th className="text-left p-3">Techniques</th><th className="text-left p-3">MITRE</th></tr></thead>
        <tbody>{catalog.map(b => <tr key={b.name} className="border-t"><td className="p-3 font-mono font-medium">{b.name}</td>
          <td className="p-3"><span className="px-2 py-0.5 bg-blue-500/10 text-blue-500 rounded text-xs">{b.category}</span></td>
          <td className="p-3">{b.os}</td>
          <td className="p-3"><div className="flex flex-wrap gap-1">{b.techniques.map(t => <span key={t} className="px-1.5 py-0.5 bg-muted text-xs rounded">{t}</span>)}</div></td>
          <td className="p-3 font-mono text-xs">{b.mitre}</td></tr>)}</tbody>
      </table></div>
    </div>
  );
}
