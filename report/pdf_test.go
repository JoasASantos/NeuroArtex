package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BaaRai/NeuroArtex/db"
)

func TestBuildTypstDocument(t *testing.T) {
	findings := []*db.DBFinding{
		{
			ID: 1, VulnClass: "sqli", Name: "SQL Injection in Login",
			Severity: "critical", Summary: "The login form is vulnerable to SQL injection.",
			Evidence: "POST /login user=admin'-- returns 200 OK with admin session",
			Status: "confirmed", VerificationStatus: "verified", PoELevel: 3,
			ConfidenceRationale: "Reproduced 3 times with different payloads",
			CreatedAt: time.Now(),
		},
		{
			ID: 2, VulnClass: "xss", Name: "Reflected XSS in Search",
			Severity: "high", Summary: "Search parameter reflects user input without encoding.",
			Evidence: "GET /search?q=<script>alert(1)</script> reflects in response body",
			Status: "confirmed", VerificationStatus: "verified", PoELevel: 2,
			CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			CreatedAt: time.Now(),
		},
		{
			ID: 3, VulnClass: "info", Name: "Server Version Disclosed",
			Severity: "low", Summary: "Server header reveals Apache 2.4.49",
			Evidence: "Server: Apache/2.4.49",
			Status: "pending", VerificationStatus: "unverified",
			CreatedAt: time.Now(),
		},
	}

	cfg := PDFConfig{
		CompanyName:    "Acme Corp",
		AssessorName:   "NeuroArtex Security Team",
		DateRange:      "Dec 15-28, 2026",
		Classification: "CONFIDENTIAL",
		Version:        "1.0",
	}

	doc := buildTypstDocument(findings, cfg)

	// Verify document structure
	if !strings.Contains(doc, "Penetration Test Report") {
		t.Error("missing title")
	}
	if !strings.Contains(doc, "Acme Corp") {
		t.Error("missing company name")
	}
	if !strings.Contains(doc, "SQL Injection in Login") {
		t.Error("missing finding title")
	}
	if !strings.Contains(doc, "CRITICAL") {
		t.Error("missing severity badge")
	}
	if !strings.Contains(doc, "CVSS:3.1") {
		t.Error("missing CVSS vector")
	}
	if !strings.Contains(doc, "Table of Contents") {
		t.Error("missing TOC")
	}
	if !strings.Contains(doc, "Executive Summary") {
		t.Error("missing executive summary")
	}
	if !strings.Contains(doc, "Methodology") {
		t.Error("missing methodology")
	}
	if !strings.Contains(doc, "Reproduced 3 times") {
		t.Error("missing confidence rationale")
	}
}

func TestGeneratePDF(t *testing.T) {
	if !TypstAvailable() {
		t.Skip("typst not installed")
	}

	findings := []*db.DBFinding{
		{
			ID: 1, VulnClass: "sqli", Name: "Test Finding",
			Severity: "high", Summary: "Test summary",
			Evidence: "Test evidence", Status: "confirmed",
			VerificationStatus: "verified", CreatedAt: time.Now(),
		},
	}

	cfg := PDFConfig{CompanyName: "Test Corp", AssessorName: "Tester"}
	tmpDir := filepath.Join(t.TempDir(), "pdf-test")

	pdfPath, err := GeneratePDF(findings, cfg, tmpDir)
	if err != nil {
		t.Fatalf("GeneratePDF: %v", err)
	}

	info, err := os.Stat(pdfPath)
	if err != nil {
		t.Fatalf("PDF not created: %v", err)
	}
	if info.Size() < 1000 {
		t.Errorf("PDF too small: %d bytes", info.Size())
	}
}

func TestCountSeverities(t *testing.T) {
	findings := []*db.DBFinding{
		{Severity: "critical"}, {Severity: "critical"},
		{Severity: "high"}, {Severity: "high"}, {Severity: "high"},
		{Severity: "medium"},
		{Severity: "low"}, {Severity: "low"},
		{Severity: "info"},
	}
	s := countSeverities(findings)
	if s.critical != 2 || s.high != 3 || s.medium != 1 || s.low != 2 || s.info != 1 {
		t.Errorf("counts wrong: %+v", s)
	}
}

func TestEscTypst(t *testing.T) {
	input := "test #hash $dollar @mention <angle> _under *bold"
	got := escTypst(input)
	if strings.Contains(got, "#hash") && !strings.Contains(got, "\\#hash") {
		t.Error("failed to escape #")
	}
	if strings.Contains(got, "$dollar") && !strings.Contains(got, "\\$dollar") {
		t.Error("failed to escape $")
	}
}
