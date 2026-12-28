package arsenal

import (
	"fmt"
	"strings"
	"sync"
)

type TaskContext struct {
	Phase          string   `json:"phase"`
	Target         string   `json:"target"`
	Platform       string   `json:"platform"`
	CurrentFindings []string `json:"current_findings"`
	PreviousSteps  []string `json:"previous_steps"`
}

type TaskPlan struct {
	TTPID string        `json:"ttp_id"`
	Steps []PlannedStep `json:"steps"`
}

type PlannedStep struct {
	StepOrder       int    `json:"step_order"`
	WorkerType      string `json:"worker_type"`
	Command         string `json:"command"`
	ArtifactPath    string `json:"artifact_path,omitempty"`
	ExpectedOutcome string `json:"expected_outcome"`
	Timeout         int    `json:"timeout"`
}

type ArsenalWorkerBridge struct {
	arsenal *CustomArsenal
	mu      sync.RWMutex
}

func NewArsenalWorkerBridge(arsenal *CustomArsenal) *ArsenalWorkerBridge {
	return &ArsenalWorkerBridge{arsenal: arsenal}
}

var taskTypeToArtifactType = map[string][]ArtifactType{
	"exploit":        {ArtifactPayload, ArtifactShellcode, ArtifactExecutable, ArtifactScript},
	"recon":          {ArtifactScript, ArtifactTool, ArtifactConfig},
	"post_exploit":   {ArtifactImplant, ArtifactScript, ArtifactTool, ArtifactShellcode},
	"c2":             {ArtifactImplant, ArtifactLoader, ArtifactDropper, ArtifactShellcode},
	"persistence":    {ArtifactExecutable, ArtifactScript, ArtifactLoader, ArtifactImplant},
	"lateral":        {ArtifactPayload, ArtifactScript, ArtifactTool, ArtifactExecutable},
	"privesc":        {ArtifactExecutable, ArtifactScript, ArtifactPayload},
	"credential":     {ArtifactTool, ArtifactScript, ArtifactExecutable},
	"evasion":        {ArtifactLoader, ArtifactDropper, ArtifactShellcode, ArtifactPayload},
	"exfiltration":   {ArtifactScript, ArtifactTool},
	"mobile":         {ArtifactExecutable, ArtifactScript, ArtifactTool},
	"web":            {ArtifactScript, ArtifactPayload, ArtifactConfig},
	"binary_analysis": {ArtifactTool, ArtifactScript, ArtifactConfig},
}

func (b *ArsenalWorkerBridge) GetArtifactsForTask(taskType string, platform string) []*CustomArtifact {
	types, ok := taskTypeToArtifactType[taskType]
	if !ok {
		types = []ArtifactType{ArtifactScript, ArtifactTool}
	}

	var results []*CustomArtifact
	seen := make(map[string]bool)
	for _, t := range types {
		filter := ArtifactFilter{Type: t}
		if platform != "" {
			filter.Platform = ArtifactPlatform(platform)
		}
		for _, a := range b.arsenal.ListArtifacts(filter) {
			if !seen[a.ID] {
				results = append(results, a)
				seen[a.ID] = true
			}
		}
		if platform != "" {
			filter.Platform = PlatformMulti
			for _, a := range b.arsenal.ListArtifacts(filter) {
				if !seen[a.ID] {
					results = append(results, a)
					seen[a.ID] = true
				}
			}
		}
	}
	return results
}

var killChainPhaseToCategory = map[string][]string{
	"recon":               {"discovery", "initial_access"},
	"weaponization":       {"execution", "defense_evasion"},
	"delivery":            {"initial_access"},
	"exploitation":        {"execution", "initial_access"},
	"installation":        {"persistence", "defense_evasion"},
	"command_and_control": {"execution"},
	"actions_on_objectives": {"credential_access", "lateral_movement", "collection", "exfiltration"},
	"initial_access":      {"initial_access"},
	"execution":           {"execution"},
	"persistence":         {"persistence"},
	"privilege_escalation": {"privilege_escalation"},
	"defense_evasion":     {"defense_evasion"},
	"credential_access":   {"credential_access"},
	"discovery":           {"discovery"},
	"lateral_movement":    {"lateral_movement"},
	"collection":          {"collection"},
	"exfiltration":        {"exfiltration"},
}

func (b *ArsenalWorkerBridge) GetTTPsForPhase(killChainPhase string) []*TTPTemplate {
	categories, ok := killChainPhaseToCategory[strings.ToLower(killChainPhase)]
	if !ok {
		return nil
	}

	var results []*TTPTemplate
	seen := make(map[string]bool)
	for _, cat := range categories {
		for _, t := range b.arsenal.ListTTPs(cat) {
			if !seen[t.ID] {
				results = append(results, t)
				seen[t.ID] = true
			}
		}
	}
	return results
}

func (b *ArsenalWorkerBridge) BuildTaskPlan(ttpID string, variables map[string]string) (*TaskPlan, error) {
	resolved, err := b.arsenal.ResolveTTP(ttpID, variables)
	if err != nil {
		return nil, fmt.Errorf("resolving TTP: %w", err)
	}

	plan := &TaskPlan{
		TTPID: ttpID,
		Steps: make([]PlannedStep, 0, len(resolved.ResolvedSteps)),
	}

	for _, step := range resolved.ResolvedSteps {
		workerType := step.WorkerType
		if workerType == "" {
			workerType = b.inferWorkerType(step)
		}

		planned := PlannedStep{
			StepOrder:       step.Order,
			WorkerType:      workerType,
			Command:         step.ResolvedCommand,
			ArtifactPath:    step.ArtifactPath,
			ExpectedOutcome: step.ExpectedOutput,
			Timeout:         step.Timeout,
		}
		if planned.Timeout == 0 {
			planned.Timeout = 300
		}
		plan.Steps = append(plan.Steps, planned)
	}

	return plan, nil
}

func (b *ArsenalWorkerBridge) SuggestArtifacts(context TaskContext) []*CustomArtifact {
	b.mu.RLock()
	defer b.mu.RUnlock()

	var candidates []*CustomArtifact
	seen := make(map[string]bool)

	phaseArtifacts := b.GetArtifactsForTask(context.Phase, context.Platform)
	for _, a := range phaseArtifacts {
		if !seen[a.ID] {
			candidates = append(candidates, a)
			seen[a.ID] = true
		}
	}

	for _, finding := range context.CurrentFindings {
		for _, a := range b.arsenal.SearchArtifacts(finding) {
			if !seen[a.ID] {
				candidates = append(candidates, a)
				seen[a.ID] = true
			}
		}
	}

	scored := make([]struct {
		art   *CustomArtifact
		score int
	}, 0, len(candidates))

	for _, a := range candidates {
		score := 0
		if a.Verified {
			score += 10
		}
		score += a.UsageCount
		if a.Platform == ArtifactPlatform(context.Platform) {
			score += 5
		}
		if a.Platform == PlatformMulti {
			score += 2
		}

		for _, finding := range context.CurrentFindings {
			if strings.Contains(strings.ToLower(a.Description), strings.ToLower(finding)) {
				score += 3
			}
			for _, tag := range a.Tags {
				if strings.Contains(strings.ToLower(tag), strings.ToLower(finding)) {
					score += 2
				}
			}
		}

		scored = append(scored, struct {
			art   *CustomArtifact
			score int
		}{a, score})
	}

	for i := 0; i < len(scored); i++ {
		for j := i + 1; j < len(scored); j++ {
			if scored[j].score > scored[i].score {
				scored[i], scored[j] = scored[j], scored[i]
			}
		}
	}

	max := 10
	if len(scored) < max {
		max = len(scored)
	}
	results := make([]*CustomArtifact, max)
	for i := 0; i < max; i++ {
		results[i] = scored[i].art
	}
	return results
}

var stepActionToWorkerType = map[string]string{
	"execute_artifact": "exploit",
	"run_command":      "exploit",
	"upload_file":      "c2",
	"c2_task":          "c2",
	"check_condition":  "recon",
}

func (b *ArsenalWorkerBridge) MapToWorkerTypes(ttp *TTPTemplate) map[int]string {
	result := make(map[int]string)
	for _, step := range ttp.Steps {
		if step.WorkerType != "" {
			result[step.Order] = step.WorkerType
		} else {
			result[step.Order] = b.inferWorkerType(ResolvedStep{TTPStep: step})
		}
	}
	return result
}

func (b *ArsenalWorkerBridge) inferWorkerType(step ResolvedStep) string {
	if wt, ok := stepActionToWorkerType[step.Action]; ok {
		return wt
	}

	cmd := strings.ToLower(step.ResolvedCommand + " " + step.Command)
	switch {
	case strings.Contains(cmd, "nmap") || strings.Contains(cmd, "masscan") || strings.Contains(cmd, "recon"):
		return "recon"
	case strings.Contains(cmd, "mimikatz") || strings.Contains(cmd, "secretsdump") || strings.Contains(cmd, "hashdump"):
		return "credential"
	case strings.Contains(cmd, "psexec") || strings.Contains(cmd, "wmiexec") || strings.Contains(cmd, "smbexec"):
		return "lateral"
	case strings.Contains(cmd, "reg add") || strings.Contains(cmd, "schtasks") || strings.Contains(cmd, "sc create"):
		return "persistence"
	case strings.Contains(cmd, "potato") || strings.Contains(cmd, "printspoofer") || strings.Contains(cmd, "uac"):
		return "privesc"
	default:
		return "exploit"
	}
}
