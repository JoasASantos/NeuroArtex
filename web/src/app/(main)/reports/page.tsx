"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Separator } from "@/components/ui/separator";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  FileText,
  Download,
  Eye,
  Upload,
  FileDown,
} from "lucide-react";

const mockEngagements = [
  {
    id: "eng-001",
    name: "Perimeter Recon",
    target: "acme-corp.com",
    findings: { Critical: 2, High: 5, Medium: 8, Low: 3, Info: 2 },
  },
  {
    id: "eng-002",
    name: "Acme Web App",
    target: "app.acme-corp.com",
    findings: { Critical: 1, High: 3, Medium: 6, Low: 4, Info: 5 },
  },
  {
    id: "eng-003",
    name: "Shop Payment Flows",
    target: "shop.acme-corp.com",
    findings: { Critical: 3, High: 7, Medium: 4, Low: 2, Info: 1 },
  },
  {
    id: "eng-004",
    name: "Acme API Auth & Injection",
    target: "api.acme-corp.com",
    findings: { Critical: 0, High: 2, Medium: 5, Low: 6, Info: 3 },
  },
];

const mockReports = [
  {
    id: 1,
    date: "2026-12-27",
    target: "acme-corp.com",
    template: "Standard",
    pages: 42,
    size: "2.8 MB",
  },
  {
    id: 2,
    date: "2026-12-25",
    target: "shop.acme-corp.com",
    template: "Minimal",
    pages: 18,
    size: "1.2 MB",
  },
  {
    id: 3,
    date: "2026-12-20",
    target: "api.acme-corp.com",
    template: "Standard",
    pages: 35,
    size: "2.4 MB",
  },
];

const severityColors: Record<string, string> = {
  Critical: "#DC2626",
  High: "#EA580C",
  Medium: "#CA8A04",
  Low: "#2563EB",
  Info: "#6B7280",
};

export default function ReportsPage() {
  const [selectedEngagement, setSelectedEngagement] = useState("eng-001");
  const [companyName, setCompanyName] = useState("");
  const [testerName, setTesterName] = useState("");
  const [classification, setClassification] = useState("Confidential");
  const [template, setTemplate] = useState("standard");
  const [language, setLanguage] = useState("en");
  const [includeExecSummary, setIncludeExecSummary] = useState(true);
  const [includeMethodology, setIncludeMethodology] = useState(true);
  const [includeAppendix, setIncludeAppendix] = useState(true);

  const engagement = mockEngagements.find((e) => e.id === selectedEngagement);
  const findings = engagement?.findings ?? {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Info: 0,
  };
  const totalFindings = Object.values(findings).reduce((a, b) => a + b, 0);

  return (
    <div className="container mx-auto max-w-7xl space-y-6 p-6">
      <div>
        <h1 className="text-2xl font-bold">Report Generator</h1>
        <p className="text-muted-foreground">
          Generate professional PDF pentest reports per target or engagement
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <FileText className="h-5 w-5" />
              Report Configuration
            </CardTitle>
            <CardDescription>
              Select an engagement and configure the report output
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label>Target / Engagement</Label>
              <Select
                value={selectedEngagement}
                onValueChange={setSelectedEngagement}
              >
                <SelectTrigger>
                  <SelectValue placeholder="Select engagement" />
                </SelectTrigger>
                <SelectContent>
                  {mockEngagements.map((eng) => (
                    <SelectItem key={eng.id} value={eng.id}>
                      {eng.name} ({eng.target})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label>Company Name</Label>
                <Input
                  placeholder="Acme Corp"
                  value={companyName}
                  onChange={(e) => setCompanyName(e.target.value)}
                />
              </div>
              <div className="space-y-2">
                <Label>Tester Name</Label>
                <Input
                  placeholder="John Doe"
                  value={testerName}
                  onChange={(e) => setTesterName(e.target.value)}
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-4">
              <div className="space-y-2">
                <Label>Classification</Label>
                <Select
                  value={classification}
                  onValueChange={setClassification}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="Confidential">Confidential</SelectItem>
                    <SelectItem value="Internal">Internal</SelectItem>
                    <SelectItem value="Public">Public</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label>Template</Label>
                <Select value={template} onValueChange={setTemplate}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="standard">Standard</SelectItem>
                    <SelectItem value="minimal">Minimal</SelectItem>
                    <SelectItem value="detailed">Detailed</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label>Language</Label>
                <Select value={language} onValueChange={setLanguage}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="en">English</SelectItem>
                    <SelectItem value="pt-br">Portuguese</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <Separator />

            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <Label>Include Executive Summary</Label>
                <Switch
                  checked={includeExecSummary}
                  onCheckedChange={setIncludeExecSummary}
                />
              </div>
              <div className="flex items-center justify-between">
                <Label>Include Methodology</Label>
                <Switch
                  checked={includeMethodology}
                  onCheckedChange={setIncludeMethodology}
                />
              </div>
              <div className="flex items-center justify-between">
                <Label>Include Appendix</Label>
                <Switch
                  checked={includeAppendix}
                  onCheckedChange={setIncludeAppendix}
                />
              </div>
            </div>

            <Separator />

            <div className="rounded-lg border-2 border-dashed p-6 text-center">
              <Upload className="mx-auto h-8 w-8 text-muted-foreground" />
              <p className="mt-2 text-sm text-muted-foreground">
                Upload Company Logo (optional)
              </p>
              <p className="text-xs text-muted-foreground">
                PNG, JPG or SVG up to 2MB
              </p>
            </div>

            <Button className="w-full" size="lg">
              <FileDown className="mr-2 h-4 w-4" />
              Generate Report
            </Button>
          </CardContent>
        </Card>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>Findings Summary</CardTitle>
              <CardDescription>
                {engagement?.name} — {engagement?.target}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="mb-4 flex items-center gap-3">
                {Object.entries(findings).map(([sev, count]) => (
                  <div key={sev} className="flex-1 text-center">
                    <div
                      className="mx-auto mb-1 flex h-12 w-12 items-center justify-center rounded-lg text-white font-bold text-lg"
                      style={{ backgroundColor: severityColors[sev] }}
                    >
                      {count}
                    </div>
                    <span className="text-xs text-muted-foreground">{sev}</span>
                  </div>
                ))}
              </div>

              <div className="mb-2 flex h-4 overflow-hidden rounded-full">
                {Object.entries(findings).map(([sev, count]) =>
                  count > 0 ? (
                    <div
                      key={sev}
                      style={{
                        backgroundColor: severityColors[sev],
                        width: `${(count / totalFindings) * 100}%`,
                      }}
                    />
                  ) : null
                )}
              </div>
              <p className="text-center text-sm text-muted-foreground">
                {totalFindings} total findings
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Recent Reports</CardTitle>
              <CardDescription>Previously generated reports</CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Date</TableHead>
                    <TableHead>Target</TableHead>
                    <TableHead>Template</TableHead>
                    <TableHead>Pages</TableHead>
                    <TableHead>Size</TableHead>
                    <TableHead>Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {mockReports.map((report) => (
                    <TableRow key={report.id}>
                      <TableCell className="text-sm">
                        {report.date}
                      </TableCell>
                      <TableCell className="text-sm font-medium">
                        {report.target}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{report.template}</Badge>
                      </TableCell>
                      <TableCell className="text-sm">{report.pages}</TableCell>
                      <TableCell className="text-sm">{report.size}</TableCell>
                      <TableCell>
                        <div className="flex gap-1">
                          <Button variant="ghost" size="sm">
                            <Download className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="sm">
                            <Eye className="h-4 w-4" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
