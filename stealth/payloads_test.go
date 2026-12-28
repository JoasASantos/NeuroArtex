package stealth

import (
	"strings"
	"testing"
)

func TestNewEvasivePayloadGenerator(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	if epg == nil {
		t.Fatal("NewEvasivePayloadGenerator returned nil")
	}
	if len(epg.Techniques) == 0 {
		t.Error("no techniques loaded")
	}
	if len(epg.Encoders) == 0 {
		t.Error("no encoders loaded")
	}

	expectedEncoders := []string{"url", "double_url", "html", "unicode", "hex", "base64", "utf7", "utf16"}
	for _, name := range expectedEncoders {
		if _, ok := epg.Encoders[name]; !ok {
			t.Errorf("missing encoder: %s", name)
		}
	}
}

func TestXSSPayloads(t *testing.T) {
	epg := NewEvasivePayloadGenerator()

	contexts := []string{"tag", "attribute", "script", "url", "style", "event_handler"}
	for _, ctx := range contexts {
		payloads := epg.GenerateXSS(ctx)
		if len(payloads) == 0 {
			t.Errorf("no XSS payloads for context %s", ctx)
			continue
		}
		for _, p := range payloads {
			if p.Category != "xss" {
				t.Errorf("expected category xss, got %s", p.Category)
			}
			if p.Original == "" {
				t.Errorf("empty payload in context %s", ctx)
			}
			if p.Severity != "high" {
				t.Errorf("expected severity high for XSS, got %s", p.Severity)
			}
		}
	}

	tagPayloads := epg.GenerateXSS("tag")
	hasScript := false
	hasSVG := false
	for _, p := range tagPayloads {
		if strings.Contains(strings.ToLower(p.Original), "<script") {
			hasScript = true
		}
		if strings.Contains(strings.ToLower(p.Original), "<svg") {
			hasSVG = true
		}
	}
	if !hasScript {
		t.Error("tag context missing script-based XSS")
	}
	if !hasSVG {
		t.Error("tag context missing SVG-based XSS")
	}
}

func TestSQLiPayloads(t *testing.T) {
	epg := NewEvasivePayloadGenerator()

	dbTypes := []string{"mysql", "postgres", "mssql", "oracle", "sqlite"}
	for _, db := range dbTypes {
		payloads := epg.GenerateSQLi(db)
		if len(payloads) == 0 {
			t.Errorf("no SQLi payloads for %s", db)
			continue
		}
		for _, p := range payloads {
			if p.Category != "sqli" {
				t.Errorf("expected category sqli, got %s", p.Category)
			}
			if p.Severity != "critical" {
				t.Errorf("expected severity critical for SQLi, got %s", p.Severity)
			}
			if p.Context != db {
				t.Errorf("expected context %s, got %s", db, p.Context)
			}
		}

		hasUnion := false
		hasBlind := false
		for _, p := range payloads {
			lower := strings.ToLower(p.Original)
			if strings.Contains(lower, "union") {
				hasUnion = true
			}
			if strings.Contains(lower, "sleep") || strings.Contains(lower, "waitfor") || strings.Contains(lower, "benchmark") || strings.Contains(lower, "pg_sleep") || strings.Contains(lower, "randomblob") || strings.Contains(lower, "receive_message") {
				hasBlind = true
			}
		}
		if !hasUnion {
			t.Errorf("%s: missing UNION-based payloads", db)
		}
		if !hasBlind {
			t.Errorf("%s: missing time-based blind payloads", db)
		}
	}
}

func TestCMDiPayloads(t *testing.T) {
	epg := NewEvasivePayloadGenerator()

	for _, os := range []string{"linux", "windows"} {
		payloads := epg.GenerateCMDi(os)
		if len(payloads) == 0 {
			t.Errorf("no CMDi payloads for %s", os)
			continue
		}
		for _, p := range payloads {
			if p.Category != "cmdi" {
				t.Errorf("expected category cmdi, got %s", p.Category)
			}
		}
	}

	linuxPayloads := epg.GenerateCMDi("linux")
	hasPipe := false
	hasSemicolon := false
	hasBacktick := false
	hasDollar := false
	for _, p := range linuxPayloads {
		if strings.HasPrefix(p.Original, "|") || strings.Contains(p.Original, "| ") {
			hasPipe = true
		}
		if strings.HasPrefix(p.Original, ";") || strings.Contains(p.Original, "; ") {
			hasSemicolon = true
		}
		if strings.Contains(p.Original, "`") {
			hasBacktick = true
		}
		if strings.Contains(p.Original, "$(") {
			hasDollar = true
		}
	}
	if !hasPipe {
		t.Error("linux CMDi missing pipe injection")
	}
	if !hasSemicolon {
		t.Error("linux CMDi missing semicolon injection")
	}
	if !hasBacktick {
		t.Error("linux CMDi missing backtick injection")
	}
	if !hasDollar {
		t.Error("linux CMDi missing $() injection")
	}
}

func TestSSRFPayloads(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	payloads := epg.GenerateSSRF()

	if len(payloads) == 0 {
		t.Fatal("no SSRF payloads generated")
	}

	hasIPv6 := false
	hasHexIP := false
	hasDecimalIP := false
	hasMetadata := false
	for _, p := range payloads {
		if strings.Contains(p.Original, "[::1]") || strings.Contains(p.Original, "[0:0:0:0") {
			hasIPv6 = true
		}
		if strings.Contains(p.Original, "0x7f") {
			hasHexIP = true
		}
		if strings.Contains(p.Original, "2130706433") {
			hasDecimalIP = true
		}
		if strings.Contains(p.Original, "169.254.169.254") || strings.Contains(p.Original, "metadata.google") {
			hasMetadata = true
		}
	}
	if !hasIPv6 {
		t.Error("missing IPv6 SSRF payloads")
	}
	if !hasHexIP {
		t.Error("missing hex IP SSRF payloads")
	}
	if !hasDecimalIP {
		t.Error("missing decimal IP SSRF payloads")
	}
	if !hasMetadata {
		t.Error("missing cloud metadata SSRF payloads")
	}
}

func TestXXEPayloads(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	payloads := epg.GenerateXXE()
	if len(payloads) == 0 {
		t.Fatal("no XXE payloads generated")
	}

	hasEntity := false
	hasXInclude := false
	for _, p := range payloads {
		if strings.Contains(p.Original, "ENTITY") {
			hasEntity = true
		}
		if strings.Contains(p.Original, "XInclude") {
			hasXInclude = true
		}
	}
	if !hasEntity {
		t.Error("missing entity-based XXE")
	}
	if !hasXInclude {
		t.Error("missing XInclude-based XXE")
	}
}

func TestSSTIPayloads(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	engines := []string{"jinja2", "twig", "freemarker", "erb", "pug", "mako", "velocity"}
	for _, engine := range engines {
		payloads := epg.GenerateSSTI(engine)
		if len(payloads) == 0 {
			t.Errorf("no SSTI payloads for engine %s", engine)
		}
	}
}

func TestPathTraversalPayloads(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	payloads := epg.GeneratePathTraversal()
	if len(payloads) == 0 {
		t.Fatal("no path traversal payloads generated")
	}

	hasUnix := false
	hasWindows := false
	hasEncoded := false
	for _, p := range payloads {
		if strings.Contains(p.Original, "/etc/passwd") {
			hasUnix = true
		}
		if strings.Contains(p.Original, "windows") || strings.Contains(p.Original, "Windows") {
			hasWindows = true
		}
		if strings.Contains(p.Original, "%2f") || strings.Contains(p.Original, "%5c") || strings.Contains(p.Original, "%252f") {
			hasEncoded = true
		}
	}
	if !hasUnix {
		t.Error("missing Unix path traversal")
	}
	if !hasWindows {
		t.Error("missing Windows path traversal")
	}
	if !hasEncoded {
		t.Error("missing encoded path traversal")
	}
}

func TestEncodings(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	payload := "<script>alert(1)</script>"

	encodings := []string{"url", "double_url", "html", "unicode", "hex", "base64", "utf7", "utf16"}
	seen := make(map[string]bool)

	for _, enc := range encodings {
		result := epg.ApplyEncoding(payload, enc)
		if result == "" {
			t.Errorf("encoding %s produced empty result", enc)
			continue
		}
		if result == payload && enc != "none" {
			t.Errorf("encoding %s did not modify payload", enc)
		}
		if seen[result] {
			t.Errorf("encoding %s produced duplicate output", enc)
		}
		seen[result] = true
	}

	unchanged := epg.ApplyEncoding(payload, "nonexistent")
	if unchanged != payload {
		t.Error("unknown encoding should return original payload")
	}
}

func TestEncodingRoundTrip(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	payload := "test payload with spaces"

	roundTrip := []string{"url", "base64", "html"}
	for _, enc := range roundTrip {
		encoder := epg.Encoders[enc]
		encoded := encoder.Encode(payload)
		decoded := encoder.Decode(encoded)
		if decoded != payload {
			t.Errorf("encoding %s round-trip failed: got %q, want %q", enc, decoded, payload)
		}
	}
}

func TestWAFBypass(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	payload := "' UNION SELECT username,password FROM users--"

	wafTypes := []string{"cloudflare", "akamai", "modsecurity", "f5", "imperva", "barracuda", "sucuri", "aws_waf"}
	for _, waf := range wafTypes {
		results := epg.ApplyWAFBypass(payload, waf)
		if len(results) == 0 {
			t.Errorf("no WAF bypass results for %s", waf)
			continue
		}

		allSame := true
		for _, r := range results {
			if r != payload {
				allSame = false
				break
			}
		}
		if allSame {
			t.Errorf("WAF bypass for %s produced no modifications", waf)
		}
	}

	unknownResults := epg.ApplyWAFBypass(payload, "unknown_waf")
	if len(unknownResults) != 1 || unknownResults[0] != payload {
		t.Error("unknown WAF type should return original payload")
	}
}

func TestWAFBypassDiversity(t *testing.T) {
	epg := NewEvasivePayloadGenerator()
	payload := "' OR 1=1--"

	cfResults := epg.ApplyWAFBypass(payload, "cloudflare")
	akResults := epg.ApplyWAFBypass(payload, "akamai")

	if len(cfResults) == len(akResults) {
		allSame := true
		for i := range cfResults {
			if i < len(akResults) && cfResults[i] != akResults[i] {
				allSame = false
				break
			}
		}
		if allSame {
			t.Error("cloudflare and akamai bypasses should differ")
		}
	}
}
