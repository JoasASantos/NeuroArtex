package arsenal

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type ArtifactType string

const (
	ArtifactShellcode    ArtifactType = "shellcode"
	ArtifactExecutable   ArtifactType = "executable"
	ArtifactScript       ArtifactType = "script"
	ArtifactConfig       ArtifactType = "config"
	ArtifactPayload      ArtifactType = "payload"
	ArtifactLoader       ArtifactType = "loader"
	ArtifactDropper      ArtifactType = "dropper"
	ArtifactImplant      ArtifactType = "implant"
	ArtifactTool         ArtifactType = "tool"
	ArtifactTTPTemplate  ArtifactType = "ttp_template"
)

type ArtifactPlatform string

const (
	PlatformWindows ArtifactPlatform = "windows"
	PlatformLinux   ArtifactPlatform = "linux"
	PlatformMacOS   ArtifactPlatform = "macos"
	PlatformMulti   ArtifactPlatform = "multi"
	PlatformAndroid ArtifactPlatform = "android"
	PlatformIOS     ArtifactPlatform = "ios"
)

type CustomArtifact struct {
	ID              string            `json:"id" yaml:"id"`
	Name            string            `json:"name" yaml:"name"`
	Description     string            `json:"description" yaml:"description"`
	Type            ArtifactType      `json:"type" yaml:"type"`
	Platform        ArtifactPlatform  `json:"platform" yaml:"platform"`
	FilePath        string            `json:"file_path" yaml:"file_path"`
	Hash            string            `json:"hash" yaml:"hash"`
	MITRETechniques []string          `json:"mitre_techniques" yaml:"mitre_techniques"`
	Tags            []string          `json:"tags" yaml:"tags"`
	Metadata        map[string]string `json:"metadata" yaml:"metadata"`
	CreatedAt       time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at" yaml:"updated_at"`
	Verified        bool              `json:"verified" yaml:"verified"`
	UsageCount      int               `json:"usage_count" yaml:"usage_count"`
}

type TTPTemplate struct {
	ID                string                `json:"id" yaml:"id"`
	Name              string                `json:"name" yaml:"name"`
	Description       string                `json:"description" yaml:"description"`
	Category          string                `json:"category" yaml:"category"`
	MITRETechniques   []string              `json:"mitre_techniques" yaml:"mitre_techniques"`
	Platform          ArtifactPlatform      `json:"platform" yaml:"platform"`
	RequiredArtifacts []string              `json:"required_artifacts" yaml:"required_artifacts"`
	RequiredTools     []string              `json:"required_tools" yaml:"required_tools"`
	Steps             []TTPStep             `json:"steps" yaml:"steps"`
	Variables         map[string]TTPVariable `json:"variables" yaml:"variables"`
	Atomic            bool                  `json:"atomic" yaml:"atomic"`
	AutomationLevel   string                `json:"automation_level" yaml:"automation_level"`
	Tags              []string              `json:"tags" yaml:"tags"`
	CreatedAt         time.Time             `json:"created_at" yaml:"created_at"`
}

type TTPStep struct {
	Order          int    `json:"order" yaml:"order"`
	Name           string `json:"name" yaml:"name"`
	Description    string `json:"description" yaml:"description"`
	Action         string `json:"action" yaml:"action"`
	ArtifactID     string `json:"artifact_id,omitempty" yaml:"artifact_id,omitempty"`
	Command        string `json:"command,omitempty" yaml:"command,omitempty"`
	WorkerType     string `json:"worker_type,omitempty" yaml:"worker_type,omitempty"`
	ExpectedOutput string `json:"expected_output,omitempty" yaml:"expected_output,omitempty"`
	OnSuccess      string `json:"on_success" yaml:"on_success"`
	OnFailure      string `json:"on_failure" yaml:"on_failure"`
	Timeout        int    `json:"timeout" yaml:"timeout"`
}

type TTPVariable struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description" yaml:"description"`
	Type        string `json:"type" yaml:"type"`
	Default     string `json:"default" yaml:"default"`
	Required    bool   `json:"required" yaml:"required"`
}

type ArtifactFilter struct {
	Type            ArtifactType     `json:"type,omitempty"`
	Platform        ArtifactPlatform `json:"platform,omitempty"`
	Tags            []string         `json:"tags,omitempty"`
	MITRETechnique  string           `json:"mitre_technique,omitempty"`
}

type ResolvedTTP struct {
	Template          *TTPTemplate      `json:"template"`
	ResolvedSteps     []ResolvedStep    `json:"resolved_steps"`
	ResolvedVariables map[string]string `json:"resolved_variables"`
}

type ResolvedStep struct {
	TTPStep
	ResolvedCommand string `json:"resolved_command"`
	ArtifactPath    string `json:"artifact_path,omitempty"`
}

type CustomArsenal struct {
	mu          sync.RWMutex
	artifacts   map[string]*CustomArtifact
	templates   map[string]*TTPTemplate
	storagePath string
}

func NewCustomArsenal(storagePath string) *CustomArsenal {
	os.MkdirAll(filepath.Join(storagePath, "artifacts"), 0o755)
	os.MkdirAll(filepath.Join(storagePath, "ttps"), 0o755)
	return &CustomArsenal{
		artifacts:   make(map[string]*CustomArtifact),
		templates:   make(map[string]*TTPTemplate),
		storagePath: storagePath,
	}
}

func generateID(prefix, seed string) string {
	h := sha256.Sum256([]byte(seed + fmt.Sprintf("%d", time.Now().UnixNano())))
	return fmt.Sprintf("%s%x", prefix, h[:4])
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func (ca *CustomArsenal) ImportArtifact(name string, artifactType ArtifactType, platform ArtifactPlatform, filePath string, metadata map[string]string) (*CustomArtifact, error) {
	if _, err := os.Stat(filePath); err != nil {
		return nil, fmt.Errorf("source file not found: %w", err)
	}

	hash, err := hashFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("hashing file: %w", err)
	}

	id := generateID("art_", name)
	ext := filepath.Ext(filePath)
	destPath := filepath.Join(ca.storagePath, "artifacts", id+ext)

	src, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer src.Close()

	dst, err := os.Create(destPath)
	if err != nil {
		return nil, err
	}
	defer dst.Close()

	if _, err := io.Copy(dst, src); err != nil {
		return nil, fmt.Errorf("copying artifact: %w", err)
	}

	if metadata == nil {
		metadata = make(map[string]string)
	}

	now := time.Now()
	artifact := &CustomArtifact{
		ID:          id,
		Name:        name,
		Type:        artifactType,
		Platform:    platform,
		FilePath:    destPath,
		Hash:        hash,
		Tags:        []string{},
		Metadata:    metadata,
		MITRETechniques: []string{},
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	ca.mu.Lock()
	ca.artifacts[id] = artifact
	ca.mu.Unlock()

	return artifact, nil
}

func (ca *CustomArsenal) RemoveArtifact(id string) error {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	art, ok := ca.artifacts[id]
	if !ok {
		return fmt.Errorf("artifact %s not found", id)
	}
	os.Remove(art.FilePath)
	delete(ca.artifacts, id)
	return nil
}

func (ca *CustomArsenal) GetArtifact(id string) (*CustomArtifact, bool) {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	a, ok := ca.artifacts[id]
	return a, ok
}

func (ca *CustomArsenal) ListArtifacts(filter ArtifactFilter) []*CustomArtifact {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	var out []*CustomArtifact
	for _, a := range ca.artifacts {
		if filter.Type != "" && a.Type != filter.Type {
			continue
		}
		if filter.Platform != "" && a.Platform != filter.Platform {
			continue
		}
		if filter.MITRETechnique != "" && !containsStr(a.MITRETechniques, filter.MITRETechnique) {
			continue
		}
		if len(filter.Tags) > 0 && !hasAnyTag(a.Tags, filter.Tags) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (ca *CustomArsenal) SearchArtifacts(query string) []*CustomArtifact {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	q := strings.ToLower(query)
	var out []*CustomArtifact
	for _, a := range ca.artifacts {
		if strings.Contains(strings.ToLower(a.Name), q) ||
			strings.Contains(strings.ToLower(a.Description), q) ||
			containsStrFuzzy(a.Tags, q) ||
			containsStrFuzzy(a.MITRETechniques, q) {
			out = append(out, a)
		}
	}
	return out
}

func (ca *CustomArsenal) TagArtifact(id string, tags []string) error {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	a, ok := ca.artifacts[id]
	if !ok {
		return fmt.Errorf("artifact %s not found", id)
	}
	seen := make(map[string]bool)
	for _, t := range a.Tags {
		seen[t] = true
	}
	for _, t := range tags {
		if !seen[t] {
			a.Tags = append(a.Tags, t)
			seen[t] = true
		}
	}
	a.UpdatedAt = time.Now()
	return nil
}

func (ca *CustomArsenal) VerifyArtifact(id string) error {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	a, ok := ca.artifacts[id]
	if !ok {
		return fmt.Errorf("artifact %s not found", id)
	}
	a.Verified = true
	a.UpdatedAt = time.Now()
	return nil
}

func (ca *CustomArsenal) ImportTTP(template *TTPTemplate) error {
	if template.ID == "" {
		template.ID = generateID("ttp_", template.Name)
	}
	if template.CreatedAt.IsZero() {
		template.CreatedAt = time.Now()
	}
	if template.AutomationLevel == "" {
		template.AutomationLevel = "semi"
	}
	if template.Variables == nil {
		template.Variables = make(map[string]TTPVariable)
	}

	ca.mu.Lock()
	ca.templates[template.ID] = template
	ca.mu.Unlock()
	return nil
}

// atomicRedTeamYAML mirrors the Atomic Red Team test file format.
type atomicRedTeamYAML struct {
	Technique   string            `yaml:"attack_technique"`
	DisplayName string            `yaml:"display_name"`
	Tests       []atomicTestYAML  `yaml:"atomic_tests"`
}

type atomicTestYAML struct {
	Name        string                        `yaml:"name"`
	Description string                        `yaml:"description"`
	Platforms   []string                      `yaml:"supported_platforms"`
	Executor    atomicExecutorYAML            `yaml:"executor"`
	InputArgs   map[string]atomicInputArgYAML `yaml:"input_arguments"`
}

type atomicExecutorYAML struct {
	Name    string `yaml:"name"`
	Command string `yaml:"command"`
	Cleanup string `yaml:"cleanup_command"`
}

type atomicInputArgYAML struct {
	Description string `yaml:"description"`
	Type        string `yaml:"type"`
	Default     string `yaml:"default"`
}

func (ca *CustomArsenal) ImportTTPFromYAML(yamlData []byte) (*TTPTemplate, error) {
	var art atomicRedTeamYAML
	if err := yaml.Unmarshal(yamlData, &art); err != nil {
		return nil, fmt.Errorf("parsing Atomic Red Team YAML: %w", err)
	}

	if len(art.Tests) == 0 {
		return nil, fmt.Errorf("no atomic tests found in YAML")
	}

	test := art.Tests[0]

	platform := PlatformMulti
	if len(test.Platforms) == 1 {
		platform = ArtifactPlatform(test.Platforms[0])
	}

	variables := make(map[string]TTPVariable)
	for name, arg := range test.InputArgs {
		varType := "string"
		switch strings.ToLower(arg.Type) {
		case "url":
			varType = "string"
		case "path":
			varType = "path"
		case "integer":
			varType = "string"
		}
		variables[name] = TTPVariable{
			Name:        name,
			Description: arg.Description,
			Type:        varType,
			Default:     arg.Default,
			Required:    arg.Default == "",
		}
	}

	category := techniqueToCategory(art.Technique)

	steps := []TTPStep{
		{
			Order:       1,
			Name:        test.Name,
			Description: test.Description,
			Action:      "run_command",
			Command:     test.Executor.Command,
			WorkerType:  executorToWorkerType(test.Executor.Name),
			OnSuccess:   "continue",
			OnFailure:   "abort",
			Timeout:     300,
		},
	}

	if test.Executor.Cleanup != "" {
		steps = append(steps, TTPStep{
			Order:       2,
			Name:        "cleanup",
			Description: "Cleanup after test execution",
			Action:      "run_command",
			Command:     test.Executor.Cleanup,
			WorkerType:  executorToWorkerType(test.Executor.Name),
			OnSuccess:   "continue",
			OnFailure:   "skip",
			Timeout:     60,
		})
	}

	tmpl := &TTPTemplate{
		Name:            art.DisplayName + ": " + test.Name,
		Description:     test.Description,
		Category:        category,
		MITRETechniques: []string{art.Technique},
		Platform:        platform,
		Steps:           steps,
		Variables:       variables,
		Atomic:          true,
		AutomationLevel: "full",
		Tags:            []string{"atomic-red-team", "imported"},
		CreatedAt:       time.Now(),
	}

	for i := 1; i < len(art.Tests); i++ {
		extra := art.Tests[i]
		step := TTPStep{
			Order:       len(tmpl.Steps) + 1,
			Name:        extra.Name,
			Description: extra.Description,
			Action:      "run_command",
			Command:     extra.Executor.Command,
			WorkerType:  executorToWorkerType(extra.Executor.Name),
			OnSuccess:   "continue",
			OnFailure:   "skip",
			Timeout:     300,
		}
		tmpl.Steps = append(tmpl.Steps, step)

		for name, arg := range extra.InputArgs {
			if _, exists := tmpl.Variables[name]; !exists {
				variables[name] = TTPVariable{
					Name:        name,
					Description: arg.Description,
					Type:        "string",
					Default:     arg.Default,
					Required:    arg.Default == "",
				}
			}
		}
	}

	if err := ca.ImportTTP(tmpl); err != nil {
		return nil, err
	}
	return tmpl, nil
}

// calderaAdversary mirrors CALDERA's adversary profile JSON.
type calderaAdversary struct {
	ID          string           `json:"adversary_id"`
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Objective   string           `json:"objective"`
	Abilities   []calderaAbility `json:"atomic_ordering"`
}

type calderaAbility struct {
	ID          string `json:"ability_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Tactic      string `json:"tactic"`
	Technique   string `json:"technique_id"`
	TechName    string `json:"technique_name"`
	Executor    string `json:"executor"`
	Command     string `json:"command"`
	Platform    string `json:"platform"`
	Cleanup     string `json:"cleanup"`
}

func (ca *CustomArsenal) ImportTTPFromCALDERA(jsonData []byte) (*TTPTemplate, error) {
	var adv calderaAdversary
	if err := json.Unmarshal(jsonData, &adv); err != nil {
		return nil, fmt.Errorf("parsing CALDERA JSON: %w", err)
	}

	if len(adv.Abilities) == 0 {
		return nil, fmt.Errorf("no abilities found in CALDERA adversary profile")
	}

	var techniques []string
	var steps []TTPStep
	variables := make(map[string]TTPVariable)

	for i, ability := range adv.Abilities {
		if ability.Technique != "" && !containsStr(techniques, ability.Technique) {
			techniques = append(techniques, ability.Technique)
		}
		step := TTPStep{
			Order:       i + 1,
			Name:        ability.Name,
			Description: ability.Description,
			Action:      "run_command",
			Command:     ability.Command,
			WorkerType:  executorToWorkerType(ability.Executor),
			OnSuccess:   "continue",
			OnFailure:   "skip",
			Timeout:     300,
		}
		steps = append(steps, step)

		extractCALDERAVars(ability.Command, variables)
	}

	category := "execution"
	if len(adv.Abilities) > 0 && adv.Abilities[0].Tactic != "" {
		category = adv.Abilities[0].Tactic
	}

	tmpl := &TTPTemplate{
		Name:            adv.Name,
		Description:     adv.Description,
		Category:        category,
		MITRETechniques: techniques,
		Platform:        PlatformMulti,
		Steps:           steps,
		Variables:       variables,
		Atomic:          false,
		AutomationLevel: "full",
		Tags:            []string{"caldera", "imported"},
		CreatedAt:       time.Now(),
	}

	if err := ca.ImportTTP(tmpl); err != nil {
		return nil, err
	}
	return tmpl, nil
}

func (ca *CustomArsenal) RemoveTTP(id string) error {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if _, ok := ca.templates[id]; !ok {
		return fmt.Errorf("TTP template %s not found", id)
	}
	delete(ca.templates, id)
	return nil
}

func (ca *CustomArsenal) GetTTP(id string) (*TTPTemplate, bool) {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	t, ok := ca.templates[id]
	return t, ok
}

func (ca *CustomArsenal) ListTTPs(category string) []*TTPTemplate {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	var out []*TTPTemplate
	for _, t := range ca.templates {
		if category != "" && t.Category != category {
			continue
		}
		out = append(out, t)
	}
	return out
}

func (ca *CustomArsenal) SearchTTPs(query string) []*TTPTemplate {
	ca.mu.RLock()
	defer ca.mu.RUnlock()

	q := strings.ToLower(query)
	var out []*TTPTemplate
	for _, t := range ca.templates {
		if strings.Contains(strings.ToLower(t.Name), q) ||
			strings.Contains(strings.ToLower(t.Description), q) ||
			containsStrFuzzy(t.Tags, q) ||
			containsStrFuzzy(t.MITRETechniques, q) ||
			strings.Contains(strings.ToLower(t.Category), q) {
			out = append(out, t)
		}
	}
	return out
}

func (ca *CustomArsenal) ResolveTTP(templateID string, variables map[string]string) (*ResolvedTTP, error) {
	ca.mu.RLock()
	tmpl, ok := ca.templates[templateID]
	ca.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("TTP template %s not found", templateID)
	}

	resolved := make(map[string]string)
	for name, v := range tmpl.Variables {
		if val, provided := variables[name]; provided {
			resolved[name] = val
		} else if v.Default != "" {
			resolved[name] = v.Default
		} else if v.Required {
			return nil, fmt.Errorf("required variable %q not provided", name)
		}
	}

	var steps []ResolvedStep
	for _, step := range tmpl.Steps {
		cmd := step.Command
		for varName, varVal := range resolved {
			cmd = strings.ReplaceAll(cmd, "#{"+varName+"}", varVal)
			cmd = strings.ReplaceAll(cmd, "${"+varName+"}", varVal)
		}

		rs := ResolvedStep{
			TTPStep:         step,
			ResolvedCommand: cmd,
		}

		if step.ArtifactID != "" {
			if path, err := ca.GetArtifactPath(step.ArtifactID); err == nil {
				rs.ArtifactPath = path
			}
		}

		steps = append(steps, rs)
	}

	return &ResolvedTTP{
		Template:          tmpl,
		ResolvedSteps:     steps,
		ResolvedVariables: resolved,
	}, nil
}

func (ca *CustomArsenal) ExportAsSkill(templateID string) (string, error) {
	ca.mu.RLock()
	tmpl, ok := ca.templates[templateID]
	ca.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("TTP template %s not found", templateID)
	}

	var sb strings.Builder
	sb.WriteString("---\n")
	sb.WriteString(fmt.Sprintf("name: %s\n", tmpl.Name))
	sb.WriteString(fmt.Sprintf("description: %s\n", tmpl.Description))
	sb.WriteString(fmt.Sprintf("category: %s\n", tmpl.Category))
	sb.WriteString(fmt.Sprintf("platform: %s\n", tmpl.Platform))
	sb.WriteString(fmt.Sprintf("automation_level: %s\n", tmpl.AutomationLevel))
	if len(tmpl.MITRETechniques) > 0 {
		sb.WriteString("mitre_techniques:\n")
		for _, t := range tmpl.MITRETechniques {
			sb.WriteString(fmt.Sprintf("  - %s\n", t))
		}
	}
	if len(tmpl.RequiredTools) > 0 {
		sb.WriteString("required_tools:\n")
		for _, t := range tmpl.RequiredTools {
			sb.WriteString(fmt.Sprintf("  - %s\n", t))
		}
	}
	if len(tmpl.Tags) > 0 {
		sb.WriteString("tags:\n")
		for _, t := range tmpl.Tags {
			sb.WriteString(fmt.Sprintf("  - %s\n", t))
		}
	}
	sb.WriteString("---\n\n")
	sb.WriteString(fmt.Sprintf("# %s\n\n", tmpl.Name))
	sb.WriteString(fmt.Sprintf("%s\n\n", tmpl.Description))

	if len(tmpl.Variables) > 0 {
		sb.WriteString("## Variables\n\n")
		sb.WriteString("| Name | Type | Required | Default | Description |\n")
		sb.WriteString("|------|------|----------|---------|-------------|\n")
		for _, v := range tmpl.Variables {
			req := "No"
			if v.Required {
				req = "Yes"
			}
			sb.WriteString(fmt.Sprintf("| `%s` | %s | %s | `%s` | %s |\n", v.Name, v.Type, req, v.Default, v.Description))
		}
		sb.WriteString("\n")
	}

	sb.WriteString("## Steps\n\n")
	for _, step := range tmpl.Steps {
		sb.WriteString(fmt.Sprintf("### Step %d: %s\n\n", step.Order, step.Name))
		if step.Description != "" {
			sb.WriteString(fmt.Sprintf("%s\n\n", step.Description))
		}
		sb.WriteString(fmt.Sprintf("- **Action:** `%s`\n", step.Action))
		if step.WorkerType != "" {
			sb.WriteString(fmt.Sprintf("- **Worker:** `%s`\n", step.WorkerType))
		}
		if step.Command != "" {
			sb.WriteString(fmt.Sprintf("- **Command:**\n```\n%s\n```\n", step.Command))
		}
		sb.WriteString(fmt.Sprintf("- **On Success:** %s | **On Failure:** %s\n", step.OnSuccess, step.OnFailure))
		if step.Timeout > 0 {
			sb.WriteString(fmt.Sprintf("- **Timeout:** %ds\n", step.Timeout))
		}
		sb.WriteString("\n")
	}

	return sb.String(), nil
}

func (ca *CustomArsenal) GetArtifactPath(id string) (string, error) {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	a, ok := ca.artifacts[id]
	if !ok {
		return "", fmt.Errorf("artifact %s not found", id)
	}
	return a.FilePath, nil
}

func (ca *CustomArsenal) IncrementUsage(id string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if a, ok := ca.artifacts[id]; ok {
		a.UsageCount++
		a.UpdatedAt = time.Now()
	}
}

func containsStr(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

func containsStrFuzzy(ss []string, q string) bool {
	for _, v := range ss {
		if strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

func hasAnyTag(have, want []string) bool {
	for _, w := range want {
		for _, h := range have {
			if strings.EqualFold(h, w) {
				return true
			}
		}
	}
	return false
}

func techniqueToCategory(technique string) string {
	prefix := strings.Split(technique, ".")[0]
	switch prefix {
	case "T1190", "T1133", "T1566", "T1078":
		return "initial_access"
	case "T1059", "T1053", "T1047":
		return "execution"
	case "T1547", "T1543", "T1136":
		return "persistence"
	case "T1548", "T1134", "T1068":
		return "privilege_escalation"
	case "T1562", "T1070", "T1027", "T1055":
		return "defense_evasion"
	case "T1003", "T1110", "T1558":
		return "credential_access"
	case "T1087", "T1082", "T1083":
		return "discovery"
	case "T1021", "T1570":
		return "lateral_movement"
	case "T1560", "T1119":
		return "collection"
	case "T1041", "T1048":
		return "exfiltration"
	}
	return "execution"
}

func executorToWorkerType(executor string) string {
	switch strings.ToLower(executor) {
	case "powershell", "psh":
		return "exploit"
	case "cmd", "command_prompt":
		return "exploit"
	case "sh", "bash":
		return "exploit"
	case "manual":
		return "recon"
	default:
		return "exploit"
	}
}

func extractCALDERAVars(command string, variables map[string]TTPVariable) {
	parts := strings.Split(command, "#{")
	for _, p := range parts[1:] {
		idx := strings.Index(p, "}")
		if idx < 0 {
			continue
		}
		name := p[:idx]
		if _, exists := variables[name]; !exists {
			variables[name] = TTPVariable{
				Name:     name,
				Type:     "string",
				Required: true,
			}
		}
	}
}
