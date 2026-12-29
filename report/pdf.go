package report

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/BaaRai/NeuroArtex/db"
)

// PDFConfig controls the pentest report layout and branding.
type PDFConfig struct {
	CompanyName  string // Client organization name
	AssessorName string // Assessor / testing firm name
	LogoPath     string // Absolute path to logo image (PNG/SVG); empty = no logo
	DateRange    string // e.g. "Dec 1-15, 2026"
	Classification string // e.g. "CONFIDENTIAL"
	Version      string // Report version, e.g. "1.0"
}

// GeneratePDF compiles findings into a professional pentest report PDF.
// It writes a .typ file, runs typst compile, and returns the PDF path.
// The caller is responsible for cleaning up tmpDir.
func GeneratePDF(findings []*db.DBFinding, cfg PDFConfig, tmpDir string) (string, error) {
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return "", fmt.Errorf("create tmpdir: %w", err)
	}

	typPath := filepath.Join(tmpDir, "report.typ")
	pdfPath := filepath.Join(tmpDir, "report.pdf")

	sortFindingsForExport(findings)

	content := buildTypstDocument(findings, cfg)
	if err := os.WriteFile(typPath, []byte(content), 0o644); err != nil {
		return "", fmt.Errorf("write typst: %w", err)
	}

	cmd := exec.Command("typst", "compile", typPath, pdfPath)
	cmd.Dir = tmpDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("typst compile: %s — %w", string(out), err)
	}

	return pdfPath, nil
}

// TypstAvailable reports whether the typst binary is on PATH.
func TypstAvailable() bool {
	_, err := exec.LookPath("typst")
	return err == nil
}

func buildTypstDocument(findings []*db.DBFinding, cfg PDFConfig) string {
	var b strings.Builder

	// Page setup
	b.WriteString(`#set page(paper: "us-letter", margin: (top: 2cm, bottom: 2cm, left: 2.5cm, right: 2.5cm))
#set text(size: 10pt, fill: rgb("333333"))
#set heading(numbering: "1.1")
#set par(leading: 0.8em)

`)

	// Cover page
	b.WriteString("#page(margin: 0cm)[\n")
	b.WriteString("  #align(center + horizon)[\n")
	if cfg.LogoPath != "" {
		fmt.Fprintf(&b, "    #image(\"%s\", width: 6cm)\n    #v(1cm)\n", escapePath(cfg.LogoPath))
	}
	b.WriteString("    #text(size: 28pt, weight: \"bold\")[Penetration Test Report]\n")
	b.WriteString("    #v(0.5cm)\n")
	if cfg.CompanyName != "" {
		fmt.Fprintf(&b, "    #text(size: 16pt)[%s]\n    #v(0.3cm)\n", escTypst(cfg.CompanyName))
	}
	if cfg.DateRange != "" {
		fmt.Fprintf(&b, "    #text(size: 12pt, fill: rgb(\"666666\"))[%s]\n    #v(0.3cm)\n", escTypst(cfg.DateRange))
	}
	if cfg.AssessorName != "" {
		fmt.Fprintf(&b, "    #text(size: 12pt)[Prepared by: %s]\n    #v(0.3cm)\n", escTypst(cfg.AssessorName))
	}
	if cfg.Classification != "" {
		fmt.Fprintf(&b, "    #v(1cm)\n    #rect(fill: rgb(\"cc0000\"), radius: 4pt, inset: 8pt)[#text(fill: white, weight: \"bold\")[%s]]\n", escTypst(cfg.Classification))
	}
	ver := cfg.Version
	if ver == "" {
		ver = "1.0"
	}
	fmt.Fprintf(&b, "    #v(0.5cm)\n    #text(size: 10pt, fill: rgb(\"999999\"))[Version %s — Generated %s]\n", escTypst(ver), time.Now().Format("January 2, 2006"))
	b.WriteString("  ]\n]\n\n")

	// Table of contents
	b.WriteString("#outline(title: \"Table of Contents\", depth: 2)\n#pagebreak()\n\n")

	// Executive summary
	stats := countSeverities(findings)
	b.WriteString("= Executive Summary\n\n")
	fmt.Fprintf(&b, "This report presents the results of a penetration test conducted")
	if cfg.CompanyName != "" {
		fmt.Fprintf(&b, " against %s", escTypst(cfg.CompanyName))
	}
	if cfg.DateRange != "" {
		fmt.Fprintf(&b, " during %s", escTypst(cfg.DateRange))
	}
	b.WriteString(".\n\n")
	fmt.Fprintf(&b, "A total of *%d* findings were identified:\n\n", len(findings))
	b.WriteString("#table(\n  columns: (1fr, 1fr, 1fr, 1fr, 1fr),\n")
	b.WriteString("  fill: (col, row) => if row == 0 { rgb(\"2c3e50\") },\n")
	b.WriteString("  text(fill: white, weight: \"bold\")[Critical], text(fill: white, weight: \"bold\")[High], text(fill: white, weight: \"bold\")[Medium], text(fill: white, weight: \"bold\")[Low], text(fill: white, weight: \"bold\")[Info],\n")
	fmt.Fprintf(&b, "  [%d], [%d], [%d], [%d], [%d],\n)\n\n", stats.critical, stats.high, stats.medium, stats.low, stats.info)

	// Risk rating chart
	b.WriteString("=== Risk Rating Summary\n\n")
	writeRiskBars(&b, stats)
	b.WriteString("\n#pagebreak()\n\n")

	// Findings
	b.WriteString("= Findings\n\n")
	for i, f := range findings {
		writeFindingTypst(&b, f, i+1)
	}

	// Methodology
	b.WriteString("#pagebreak()\n= Methodology\n\n")
	b.WriteString("Testing followed industry-standard methodologies including OWASP Testing Guide v4.2, PTES, and the MITRE ATT&CK framework. Each finding was manually verified with proof-of-concept exploitation where safe to do so.\n\n")
	b.WriteString("=== Severity Rating Scale\n\n")
	b.WriteString("#table(\n  columns: (auto, 1fr),\n")
	b.WriteString("  fill: (col, row) => if col == 0 { rgb(\"f0f0f0\") },\n")
	b.WriteString("  [*Critical*], [Immediate exploitation possible with severe business impact. CVSS 9.0–10.0.],\n")
	b.WriteString("  [*High*], [Exploitation likely with significant impact. CVSS 7.0–8.9.],\n")
	b.WriteString("  [*Medium*], [Exploitation possible under certain conditions. CVSS 4.0–6.9.],\n")
	b.WriteString("  [*Low*], [Limited impact or difficult to exploit. CVSS 0.1–3.9.],\n")
	b.WriteString("  [*Informational*], [Observation that may improve security posture.],\n)\n")

	return b.String()
}

type sevCounts struct {
	critical, high, medium, low, info int
}

func countSeverities(findings []*db.DBFinding) sevCounts {
	var s sevCounts
	for _, f := range findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			s.critical++
		case "high":
			s.high++
		case "medium":
			s.medium++
		case "low":
			s.low++
		default:
			s.info++
		}
	}
	return s
}

func writeRiskBars(b *strings.Builder, s sevCounts) {
	total := s.critical + s.high + s.medium + s.low + s.info
	if total == 0 {
		total = 1
	}
	bars := []struct {
		label string
		count int
		color string
	}{
		{"Critical", s.critical, "8b0000"},
		{"High", s.high, "cc0000"},
		{"Medium", s.medium, "e67e22"},
		{"Low", s.low, "2980b9"},
		{"Info", s.info, "7f8c8d"},
	}
	for _, bar := range bars {
		pct := float64(bar.count) / float64(total) * 100
		if bar.count == 0 {
			pct = 0
		}
		fmt.Fprintf(b, "#grid(columns: (5em, 1fr), gutter: 4pt, text(size: 9pt)[%s], rect(width: %.0f%%, height: 14pt, fill: rgb(\"%s\"), radius: 2pt)[#text(fill: white, size: 8pt)[ %d]])\n", bar.label, max(pct, 2), bar.color, bar.count)
	}
}

func writeFindingTypst(b *strings.Builder, f *db.DBFinding, idx int) {
	sev := strings.ToUpper(f.Severity)
	sevColor := severityColor(f.Severity)
	title := findingTitle(f)

	fmt.Fprintf(b, "== %d. %s\n\n", idx, escTypst(title))

	// Severity badge
	fmt.Fprintf(b, "#rect(fill: rgb(\"%s\"), radius: 4pt, inset: (x: 8pt, y: 4pt))[#text(fill: white, weight: \"bold\", size: 9pt)[%s]]\n", sevColor, sev)
	fmt.Fprintf(b, "#h(8pt) *Class:* %s\n", escTypst(f.VulnClass))
	if f.CVSSVector != "" {
		fmt.Fprintf(b, "#h(8pt) *CVSS:* `%s`\n", f.CVSSVector)
	}
	b.WriteString("\n")

	// Status
	fmt.Fprintf(b, "*Status:* %s #h(16pt) *Verification:* %s", escTypst(f.Status), escTypst(f.VerificationStatus))
	if f.PoELevel > 0 {
		fmt.Fprintf(b, " #h(16pt) *PoE Level:* %d/4", f.PoELevel)
	}
	b.WriteString("\n\n")

	// Summary
	b.WriteString("=== Description\n\n")
	b.WriteString(escTypst(f.Summary))
	b.WriteString("\n\n")

	// Evidence
	if f.Evidence != "" {
		b.WriteString("=== Evidence\n\n")
		b.WriteString("```\n")
		if len(f.Evidence) > 4000 {
			b.WriteString(f.Evidence[:4000])
			b.WriteString("\n... (truncated)")
		} else {
			b.WriteString(f.Evidence)
		}
		b.WriteString("\n```\n\n")
	}

	// Detailed report
	if f.Report != "" {
		b.WriteString("=== Detailed Analysis\n\n")
		b.WriteString(escTypst(f.Report))
		b.WriteString("\n\n")
	}

	// Confidence
	if f.ConfidenceRationale != "" {
		b.WriteString("=== Confidence Rationale\n\n")
		b.WriteString(escTypst(f.ConfidenceRationale))
		b.WriteString("\n\n")
	}

	// Counterevidence
	if f.Counterevidence != "" {
		b.WriteString("=== Counterevidence\n\n")
		b.WriteString(escTypst(f.Counterevidence))
		b.WriteString("\n\n")
	}

	b.WriteString("#line(length: 100%, stroke: 0.5pt + rgb(\"cccccc\"))\n\n")
}

func severityColor(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "8b0000"
	case "high":
		return "cc0000"
	case "medium":
		return "e67e22"
	case "low":
		return "2980b9"
	default:
		return "7f8c8d"
	}
}

func escTypst(s string) string {
	r := strings.NewReplacer(
		"#", "\\#",
		"$", "\\$",
		"@", "\\@",
		"<", "\\<",
		">", "\\>",
		"_", "\\_",
		"*", "\\*",
	)
	return r.Replace(s)
}

func escapePath(s string) string {
	return strings.ReplaceAll(s, `\`, `\\`)
}
