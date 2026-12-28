package integration

import (
	"bufio"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/BaaRai/NeuroArtex/shield"
	"github.com/BaaRai/NeuroArtex/stealth"
)

const (
	CapShield          CapabilityName = "prompt_injection_shield"
	CapStealth         CapabilityName = "stealth_infra"
	CapEvasivePayloads CapabilityName = "evasive_payloads"
	CapAdversaryEmul   CapabilityName = "adversary_emulation"
	CapICSAttack       CapabilityName = "ics_ot_attack"
)

type EnhancedCapabilities struct {
	Shield     *shield.Shield
	Stealth    *stealth.StealthEngine
	PayloadGen *stealth.EvasivePayloadGenerator
	SkillsDir  string
	mu         sync.RWMutex
}

func NewEnhancedCapabilities(shieldConfig shield.ShieldConfig, stealthConfig stealth.StealthConfig) *EnhancedCapabilities {
	return &EnhancedCapabilities{
		Shield:     shield.NewShield(shieldConfig),
		Stealth:    stealth.NewStealthEngine(stealthConfig),
		PayloadGen: stealth.NewEvasivePayloadGenerator(),
		SkillsDir:  "skills",
	}
}

func (ec *EnhancedCapabilities) ShieldMiddleware(source string, content string) (string, []shield.Detection) {
	ec.mu.RLock()
	defer ec.mu.RUnlock()

	output := shield.ToolOutput{
		Source:      source,
		Content:     content,
		ContentType: "text/plain",
		Timestamp:   time.Now(),
	}
	sanitized, detections := ec.Shield.Sanitize(output)
	return sanitized.Content, detections
}

func (ec *EnhancedCapabilities) GetStealthClient(profile string) (*http.Client, error) {
	ec.mu.RLock()
	defer ec.mu.RUnlock()

	if profile != "" {
		if err := ec.Stealth.SetFingerprint(profile); err != nil {
			return nil, fmt.Errorf("set fingerprint %q: %w", profile, err)
		}
	}
	return ec.Stealth.GetHTTPClient(), nil
}

func (ec *EnhancedCapabilities) GenerateEvasivePayloads(vulnType string, context string, wafType string) []stealth.EvasivePayload {
	ec.mu.RLock()
	defer ec.mu.RUnlock()

	var payloads []stealth.EvasivePayload
	switch strings.ToLower(vulnType) {
	case "xss":
		payloads = ec.PayloadGen.GenerateXSS(context)
	case "sqli":
		payloads = ec.PayloadGen.GenerateSQLi(context)
	case "cmdi":
		payloads = ec.PayloadGen.GenerateCMDi(context)
	case "ssrf":
		payloads = ec.PayloadGen.GenerateSSRF()
	case "xxe":
		payloads = ec.PayloadGen.GenerateXXE()
	case "ssti":
		payloads = ec.PayloadGen.GenerateSSTI(context)
	case "path_traversal":
		payloads = ec.PayloadGen.GeneratePathTraversal()
	}

	if wafType != "" {
		var evasive []stealth.EvasivePayload
		for _, p := range payloads {
			bypassed := ec.PayloadGen.ApplyWAFBypass(p.Original, wafType)
			for _, bp := range bypassed {
				evasive = append(evasive, stealth.EvasivePayload{
					Original:  p.Original,
					Encoded:   bp,
					Technique: p.Technique,
					Category:  p.Category,
					Encoding:  "waf_bypass_" + wafType,
					WAFBypass: []string{wafType},
					Severity:  p.Severity,
					Context:   p.Context,
				})
			}
		}
		payloads = append(payloads, evasive...)
	}
	return payloads
}

func (ec *EnhancedCapabilities) OnToolOutput(workerID string, toolName string, source string, output string) (string, error) {
	sanitized, detections := ec.ShieldMiddleware(source, output)
	if len(detections) > 0 {
		var critCount int
		for _, d := range detections {
			if d.Severity == shield.SeverityCritical {
				critCount++
			}
		}
		if critCount > 0 {
			return sanitized, fmt.Errorf("shield: %d critical injection(s) detected from %s in worker %s tool %s",
				critCount, source, workerID, toolName)
		}
	}
	return sanitized, nil
}

func (ec *EnhancedCapabilities) OnHTTPRequest(req *http.Request) (*http.Request, error) {
	ec.mu.RLock()
	defer ec.mu.RUnlock()

	built, err := ec.Stealth.BuildRequest(req.Method, req.URL.String(), req.Body)
	if err != nil {
		return req, nil
	}
	for k, vs := range req.Header {
		for _, v := range vs {
			if built.Header.Get(k) == "" {
				built.Header.Set(k, v)
			}
		}
	}
	return built, nil
}

type AdversaryProfile struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Attribution string   `json:"attribution"`
	Motivation  string   `json:"motivation"`
	Techniques  []string `json:"techniques"`
	FilePath    string   `json:"file_path"`
	Content     string   `json:"content,omitempty"`
}

type ICSSkill struct {
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"`
	Description string   `json:"description"`
	Techniques  []string `json:"techniques"`
	FilePath    string   `json:"file_path"`
	Content     string   `json:"content,omitempty"`
}

func (ec *EnhancedCapabilities) GetAdversaryProfile(name string) (*AdversaryProfile, error) {
	dir := filepath.Join(ec.SkillsDir, "adversary-emulation")
	pattern := filepath.Join(dir, "*.md")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("glob adversary profiles: %w", err)
	}
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".md")
		if strings.EqualFold(base, name) || strings.Contains(strings.ToLower(base), strings.ToLower(name)) {
			return parseAdversaryProfile(f)
		}
	}
	return nil, fmt.Errorf("adversary profile %q not found in %s", name, dir)
}

func (ec *EnhancedCapabilities) GetICSSkill(name string) (*ICSSkill, error) {
	dir := filepath.Join(ec.SkillsDir, "ics-ot")
	pattern := filepath.Join(dir, "*.md")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("glob ics skills: %w", err)
	}
	for _, f := range files {
		base := strings.TrimSuffix(filepath.Base(f), ".md")
		if strings.EqualFold(base, name) || strings.Contains(strings.ToLower(base), strings.ToLower(name)) {
			return parseICSSkill(f)
		}
	}
	return nil, fmt.Errorf("ics skill %q not found in %s", name, dir)
}

func (ec *EnhancedCapabilities) ListAdversaryProfiles() ([]AdversaryProfile, error) {
	dir := filepath.Join(ec.SkillsDir, "adversary-emulation")
	pattern := filepath.Join(dir, "*.md")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("glob adversary profiles: %w", err)
	}
	var profiles []AdversaryProfile
	for _, f := range files {
		p, err := parseAdversaryProfile(f)
		if err != nil {
			continue
		}
		p.Content = ""
		profiles = append(profiles, *p)
	}
	return profiles, nil
}

func (ec *EnhancedCapabilities) ListICSSkills() ([]ICSSkill, error) {
	dir := filepath.Join(ec.SkillsDir, "ics-ot")
	pattern := filepath.Join(dir, "*.md")
	files, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("glob ics skills: %w", err)
	}
	var skills []ICSSkill
	for _, f := range files {
		s, err := parseICSSkill(f)
		if err != nil {
			continue
		}
		s.Content = ""
		skills = append(skills, *s)
	}
	return skills, nil
}

func (ec *EnhancedCapabilities) GetCapabilityStatus() map[string]bool {
	return map[string]bool{
		string(CapShield):          ec.Shield != nil && ec.Shield.Config.Enabled,
		string(CapStealth):         ec.Stealth != nil && ec.Stealth.Config.Enabled,
		string(CapEvasivePayloads): ec.PayloadGen != nil,
		string(CapAdversaryEmul):   ec.hasSkillDir("adversary-emulation"),
		string(CapICSAttack):       ec.hasSkillDir("ics-ot"),
	}
}

func (ec *EnhancedCapabilities) hasSkillDir(sub string) bool {
	dir := filepath.Join(ec.SkillsDir, sub)
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}

func parseAdversaryProfile(path string) (*AdversaryProfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := string(data)
	p := &AdversaryProfile{
		Name:     strings.TrimSuffix(filepath.Base(path), ".md"),
		FilePath: path,
		Content:  content,
	}
	p.Description = extractFrontmatterField(content, "description")
	p.Attribution = extractBodySection(content, "Attribution")
	p.Motivation = extractBodySection(content, "Motivation")
	p.Techniques = extractMITRETechniques(content)
	return p, nil
}

func parseICSSkill(path string) (*ICSSkill, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	content := string(data)
	s := &ICSSkill{
		Name:     strings.TrimSuffix(filepath.Base(path), ".md"),
		FilePath: path,
		Content:  content,
	}
	s.Description = extractFrontmatterField(content, "description")
	s.Protocol = extractFrontmatterField(content, "name")
	if s.Protocol == "" {
		s.Protocol = s.Name
	}
	s.Techniques = extractMITRETechniques(content)
	return s, nil
}

func extractFrontmatterField(content string, field string) string {
	scanner := bufio.NewScanner(strings.NewReader(content))
	inFrontmatter := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "---" {
			if inFrontmatter {
				return ""
			}
			inFrontmatter = true
			continue
		}
		if inFrontmatter {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 && strings.TrimSpace(parts[0]) == field {
				val := strings.TrimSpace(parts[1])
				val = strings.Trim(val, "\"'")
				return val
			}
		}
	}
	return ""
}

func extractBodySection(content string, heading string) string {
	lower := strings.ToLower(heading)
	lines := strings.Split(content, "\n")
	var capture bool
	var result []string
	for _, line := range lines {
		if strings.Contains(strings.ToLower(line), lower) && strings.HasPrefix(strings.TrimSpace(line), "#") {
			capture = true
			continue
		}
		if capture {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				break
			}
			result = append(result, line)
		}
	}
	return strings.TrimSpace(strings.Join(result, "\n"))
}

func extractMITRETechniques(content string) []string {
	var techniques []string
	seen := make(map[string]bool)
	for _, field := range []string{"mitre_attack", "mitre_attack:"} {
		idx := strings.Index(content, field)
		if idx < 0 {
			continue
		}
		after := content[idx+len(field):]
		lines := strings.Split(after, "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || (strings.HasPrefix(trimmed, "---") && len(trimmed) == 3) {
				break
			}
			trimmed = strings.TrimPrefix(trimmed, "- ")
			trimmed = strings.TrimPrefix(trimmed, "[")
			trimmed = strings.TrimSuffix(trimmed, "]")
			for _, t := range strings.Split(trimmed, ",") {
				t = strings.TrimSpace(t)
				t = strings.Trim(t, "\"' ")
				if (strings.HasPrefix(t, "T") || strings.HasPrefix(t, "t")) && len(t) >= 5 && !seen[t] {
					seen[t] = true
					techniques = append(techniques, t)
				}
			}
		}
	}
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- **T") || strings.HasPrefix(trimmed, "**T") {
			parts := strings.SplitN(trimmed, "**", 3)
			if len(parts) >= 2 {
				tids := strings.TrimSpace(parts[1])
				for _, tid := range strings.Split(tids, "/") {
					tid = strings.TrimSpace(tid)
					if strings.HasPrefix(tid, "T") && len(tid) >= 5 && !seen[tid] {
						seen[tid] = true
						techniques = append(techniques, tid)
					}
				}
			}
		}
	}
	return techniques
}
