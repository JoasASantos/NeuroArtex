package deep

import (
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

type ExecutionMode string

const (
	ModeQuick      ExecutionMode = "quick"
	ModeStandard   ExecutionMode = "standard"
	ModeDeep       ExecutionMode = "deep"
	ModeExhaustive ExecutionMode = "exhaustive"
	ModeCustom     ExecutionMode = "custom"
)

type DeepConfig struct {
	Mode              ExecutionMode `json:"mode"`
	MaxRounds         int           `json:"max_rounds"`
	MaxTokensPerRound int           `json:"max_tokens_per_round"`
	TimeoutPerRound   time.Duration `json:"timeout_per_round"`
	TotalTimeout      time.Duration `json:"total_timeout"`

	UseMemory       bool   `json:"use_memory"`
	UseSharedMemory bool   `json:"use_shared_memory"`
	MemoryTargetKey string `json:"memory_target_key"`

	ExploreNewPaths bool    `json:"explore_new_paths"`
	AvoidRepeats    bool    `json:"avoid_repeats"`
	MinConfidence   float64 `json:"min_confidence"`
	PrioritizeNovel bool    `json:"prioritize_novel"`

	OnRoundComplete func(round *RoundResult) `json:"-"`
	OnNewFinding    func(finding *Finding)   `json:"-"`
	OnNewPath       func(path *AttackPath)   `json:"-"`
}

func DefaultDeepConfig() *DeepConfig {
	return &DeepConfig{
		Mode:              ModeDeep,
		MaxRounds:         5,
		MaxTokensPerRound: 100000,
		TimeoutPerRound:   10 * time.Minute,
		TotalTimeout:      60 * time.Minute,
		UseMemory:         true,
		UseSharedMemory:   true,
		ExploreNewPaths:   true,
		AvoidRepeats:      true,
		MinConfidence:     0.3,
		PrioritizeNovel:   true,
	}
}

func QuickConfig() *DeepConfig {
	return &DeepConfig{
		Mode:              ModeQuick,
		MaxRounds:         1,
		MaxTokensPerRound: 50000,
		TimeoutPerRound:   5 * time.Minute,
		TotalTimeout:      5 * time.Minute,
		UseMemory:         false,
		UseSharedMemory:   false,
		ExploreNewPaths:   false,
		AvoidRepeats:      false,
	}
}

func ExhaustiveConfig() *DeepConfig {
	return &DeepConfig{
		Mode:              ModeExhaustive,
		MaxRounds:         10,
		MaxTokensPerRound: 200000,
		TimeoutPerRound:   15 * time.Minute,
		TotalTimeout:      120 * time.Minute,
		UseMemory:         true,
		UseSharedMemory:   true,
		ExploreNewPaths:   true,
		AvoidRepeats:      true,
		MinConfidence:     0.1,
		PrioritizeNovel:   true,
	}
}

type Finding struct {
	ID          string                 `json:"id"`
	Type        string                 `json:"type"`
	Severity    string                 `json:"severity"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Evidence    string                 `json:"evidence"`
	Target      string                 `json:"target"`
	Technique   string                 `json:"technique"`
	Tool        string                 `json:"tool"`
	Confidence  float64                `json:"confidence"`
	Verified    bool                   `json:"verified"`
	Round       int                    `json:"round"`
	Metadata    map[string]interface{} `json:"metadata"`
	FoundAt     time.Time              `json:"found_at"`
	LeadsTo     []string               `json:"leads_to"`
}

type AttackPath struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Techniques  []string `json:"techniques"`
	Tools       []string `json:"tools"`
	Priority    int      `json:"priority"`
	Status      string   `json:"status"`
	FromFinding string   `json:"from_finding"`
	Confidence  float64  `json:"confidence"`
	Round       int      `json:"round"`
	Results     []string `json:"results"`
}

type TestedTechnique struct {
	Technique string    `json:"technique"`
	Tool      string    `json:"tool"`
	Target    string    `json:"target"`
	Round     int       `json:"round"`
	Success   bool      `json:"success"`
	Result    string    `json:"result"`
	Timestamp time.Time `json:"timestamp"`
}

type RoundResult struct {
	Round          int           `json:"round"`
	StartedAt      time.Time     `json:"started_at"`
	CompletedAt    time.Time     `json:"completed_at"`
	Duration       time.Duration `json:"duration"`
	NewFindings    []*Finding    `json:"new_findings"`
	NewPaths       []*AttackPath `json:"new_paths"`
	TestedCount    int           `json:"tested_count"`
	SkippedCount   int           `json:"skipped_count"`
	PathsExplored  int           `json:"paths_explored"`
	PathsRemaining int           `json:"paths_remaining"`
	TokensUsed     int           `json:"tokens_used"`
	Summary        string        `json:"summary"`
}

type SessionResult struct {
	ID              string          `json:"id"`
	Target          string          `json:"target"`
	Mode            ExecutionMode   `json:"mode"`
	StartedAt       time.Time       `json:"started_at"`
	CompletedAt     time.Time       `json:"completed_at"`
	TotalDuration   time.Duration   `json:"total_duration"`
	RoundsCompleted int             `json:"rounds_completed"`
	TotalFindings   int             `json:"total_findings"`
	TotalPaths      int             `json:"total_paths"`
	TotalTested     int             `json:"total_tested"`
	TotalSkipped    int             `json:"total_skipped"`
	TotalTokensUsed int             `json:"total_tokens_used"`
	Findings        []*Finding      `json:"findings"`
	Paths           []*AttackPath   `json:"paths"`
	Rounds          []*RoundResult  `json:"rounds"`
	StopReason      string          `json:"stop_reason"`
}

type DeepEngine struct {
	config       *DeepConfig
	findings     []*Finding
	paths        []*AttackPath
	tested       map[string]*TestedTechnique
	rounds       []*RoundResult
	memoryRecall func(target string) []Finding
	memorySave   func(finding Finding)
	mu           sync.RWMutex
	logger       func(string, ...interface{})
}

func NewDeepEngine(config *DeepConfig, logger func(string, ...interface{})) *DeepEngine {
	if config == nil {
		config = DefaultDeepConfig()
	}
	if logger == nil {
		logger = func(format string, args ...interface{}) {
			fmt.Printf("[deep] "+format+"\n", args...)
		}
	}
	return &DeepEngine{
		config:   config,
		findings: make([]*Finding, 0),
		paths:    make([]*AttackPath, 0),
		tested:   make(map[string]*TestedTechnique),
		rounds:   make([]*RoundResult, 0),
		logger:   logger,
	}
}

func (e *DeepEngine) SetMemoryCallbacks(recall func(string) []Finding, save func(Finding)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.memoryRecall = recall
	e.memorySave = save
}

func (e *DeepEngine) RecallFromMemory(target string) []Finding {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.memoryRecall != nil {
		past := e.memoryRecall(target)
		e.logger("Recalled %d past findings for target %s", len(past), target)
		return past
	}
	return nil
}

func (e *DeepEngine) IsAlreadyTested(technique, tool, target string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	key := fmt.Sprintf("%s:%s:%s", technique, tool, target)
	_, exists := e.tested[key]
	return exists
}

func (e *DeepEngine) RecordTest(technique, tool, target string, round int, success bool, result string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	key := fmt.Sprintf("%s:%s:%s", technique, tool, target)
	e.tested[key] = &TestedTechnique{
		Technique: technique,
		Tool:      tool,
		Target:    target,
		Round:     round,
		Success:   success,
		Result:    result,
		Timestamp: time.Now(),
	}
}

func (e *DeepEngine) AddFinding(finding *Finding) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if finding.ID == "" {
		finding.ID = uuid.New().String()[:8]
	}
	finding.FoundAt = time.Now()
	e.findings = append(e.findings, finding)

	if e.memorySave != nil {
		e.memorySave(*finding)
	}

	if e.config.ExploreNewPaths {
		newPaths := e.derivePathsFromFinding(finding)
		for _, p := range newPaths {
			e.paths = append(e.paths, p)
			finding.LeadsTo = append(finding.LeadsTo, p.ID)
		}
	}

	if e.config.OnNewFinding != nil {
		e.config.OnNewFinding(finding)
	}
}

func (e *DeepEngine) derivePathsFromFinding(finding *Finding) []*AttackPath {
	var paths []*AttackPath

	switch finding.Type {
	case "vulnerability":
		if finding.Severity == "critical" || finding.Severity == "high" {
			paths = append(paths, &AttackPath{
				ID:          uuid.New().String()[:8],
				Name:        fmt.Sprintf("Exploit: %s", finding.Title),
				Description: fmt.Sprintf("Attempt exploitation of %s", finding.Title),
				Techniques:  []string{"exploit_verify", "post_exploit", "privilege_escalation"},
				Tools:       []string{"metasploit", "custom_exploit"},
				Priority:    10,
				Status:      "pending",
				FromFinding: finding.ID,
				Confidence:  finding.Confidence,
			})
		} else if finding.Severity == "medium" {
			paths = append(paths, &AttackPath{
				ID:          uuid.New().String()[:8],
				Name:        fmt.Sprintf("Chain: %s", finding.Title),
				Description: fmt.Sprintf("Try chaining %s with other findings", finding.Title),
				Techniques:  []string{"chain_vulns", "escalate_impact"},
				Priority:    5,
				Status:      "pending",
				FromFinding: finding.ID,
				Confidence:  finding.Confidence * 0.7,
			})
		}
	case "credential":
		paths = append(paths, &AttackPath{
			ID:          uuid.New().String()[:8],
			Name:        "Credential reuse",
			Description: "Test discovered credentials across other services",
			Techniques:  []string{"credential_stuffing", "password_spray", "lateral_movement"},
			Tools:       []string{"hydra", "crackmapexec"},
			Priority:    9,
			Status:      "pending",
			FromFinding: finding.ID,
			Confidence:  0.8,
		})
	case "info":
		if finding.Technique == "port_scan" || finding.Technique == "service_detection" {
			paths = append(paths, &AttackPath{
				ID:          uuid.New().String()[:8],
				Name:        fmt.Sprintf("Service enum: %s", finding.Title),
				Description: "Deep enumeration of discovered services",
				Techniques:  []string{"service_enum", "version_exploit", "default_creds"},
				Priority:    6,
				Status:      "pending",
				FromFinding: finding.ID,
				Confidence:  0.6,
			})
		}
	case "config":
		paths = append(paths, &AttackPath{
			ID:          uuid.New().String()[:8],
			Name:        fmt.Sprintf("Misconfiguration: %s", finding.Title),
			Description: "Exploit discovered misconfiguration",
			Techniques:  []string{"config_abuse", "access_bypass"},
			Priority:    7,
			Status:      "pending",
			FromFinding: finding.ID,
			Confidence:  0.7,
		})
	}

	return paths
}

func (e *DeepEngine) GetNextPaths(limit int) []*AttackPath {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var pending []*AttackPath
	for _, p := range e.paths {
		if p.Status == "pending" && p.Confidence >= e.config.MinConfidence {
			pending = append(pending, p)
		}
	}

	for i := 0; i < len(pending); i++ {
		for j := i + 1; j < len(pending); j++ {
			if pending[j].Priority > pending[i].Priority {
				pending[i], pending[j] = pending[j], pending[i]
			}
		}
	}

	if limit > 0 && len(pending) > limit {
		return pending[:limit]
	}
	return pending
}

func (e *DeepEngine) UpdatePathStatus(pathID, status string, results []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.paths {
		if p.ID == pathID {
			p.Status = status
			p.Results = append(p.Results, results...)
			break
		}
	}
}

func (e *DeepEngine) StartRound() *RoundResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	round := &RoundResult{
		Round:     len(e.rounds) + 1,
		StartedAt: time.Now(),
	}
	e.rounds = append(e.rounds, round)
	e.logger("Starting round %d", round.Round)
	return round
}

func (e *DeepEngine) CompleteRound(round *RoundResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	round.CompletedAt = time.Now()
	round.Duration = round.CompletedAt.Sub(round.StartedAt)

	remaining := 0
	for _, p := range e.paths {
		if p.Status == "pending" {
			remaining++
		}
	}
	round.PathsRemaining = remaining

	e.logger("Round %d complete: %d findings, %d new paths, %d tested, %d skipped, %d paths remaining",
		round.Round, len(round.NewFindings), len(round.NewPaths),
		round.TestedCount, round.SkippedCount, remaining)

	if e.config.OnRoundComplete != nil {
		e.config.OnRoundComplete(round)
	}
}

func (e *DeepEngine) ShouldContinue() (bool, string) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	currentRound := len(e.rounds)

	if currentRound >= e.config.MaxRounds {
		return false, "max_rounds_reached"
	}

	pendingPaths := 0
	for _, p := range e.paths {
		if p.Status == "pending" && p.Confidence >= e.config.MinConfidence {
			pendingPaths++
		}
	}
	if pendingPaths == 0 && currentRound > 0 {
		return false, "all_paths_exhausted"
	}

	if currentRound > 0 {
		elapsed := time.Since(e.rounds[0].StartedAt)
		if elapsed > e.config.TotalTimeout {
			return false, "total_timeout"
		}
	}

	if currentRound >= 2 {
		lastRound := e.rounds[currentRound-1]
		prevRound := e.rounds[currentRound-2]
		if len(lastRound.NewFindings) == 0 && len(prevRound.NewFindings) == 0 {
			return false, "no_new_findings_2_rounds"
		}
	}

	return true, ""
}

func (e *DeepEngine) GetSessionResult(target string, stopReason string) *SessionResult {
	e.mu.RLock()
	defer e.mu.RUnlock()

	totalTokens := 0
	totalTested := 0
	totalSkipped := 0
	for _, r := range e.rounds {
		totalTokens += r.TokensUsed
		totalTested += r.TestedCount
		totalSkipped += r.SkippedCount
	}

	var startedAt time.Time
	if len(e.rounds) > 0 {
		startedAt = e.rounds[0].StartedAt
	}

	return &SessionResult{
		ID:              uuid.New().String()[:12],
		Target:          target,
		Mode:            e.config.Mode,
		StartedAt:       startedAt,
		CompletedAt:     time.Now(),
		TotalDuration:   time.Since(startedAt),
		RoundsCompleted: len(e.rounds),
		TotalFindings:   len(e.findings),
		TotalPaths:      len(e.paths),
		TotalTested:     totalTested,
		TotalSkipped:    totalSkipped,
		TotalTokensUsed: totalTokens,
		Findings:        e.findings,
		Paths:           e.paths,
		Rounds:          e.rounds,
		StopReason:      stopReason,
	}
}

func (e *DeepEngine) Stats() map[string]interface{} {
	e.mu.RLock()
	defer e.mu.RUnlock()

	pendingPaths := 0
	exploredPaths := 0
	successfulPaths := 0
	for _, p := range e.paths {
		switch p.Status {
		case "pending":
			pendingPaths++
		case "explored", "dead_end":
			exploredPaths++
		case "successful":
			successfulPaths++
		}
	}

	criticalFindings := 0
	highFindings := 0
	for _, f := range e.findings {
		if f.Severity == "critical" {
			criticalFindings++
		} else if f.Severity == "high" {
			highFindings++
		}
	}

	return map[string]interface{}{
		"mode":              e.config.Mode,
		"max_rounds":        e.config.MaxRounds,
		"rounds_completed":  len(e.rounds),
		"total_findings":    len(e.findings),
		"critical_findings": criticalFindings,
		"high_findings":     highFindings,
		"total_paths":       len(e.paths),
		"pending_paths":     pendingPaths,
		"explored_paths":    exploredPaths,
		"successful_paths":  successfulPaths,
		"techniques_tested": len(e.tested),
		"memory_enabled":    e.config.UseMemory,
		"shared_memory":     e.config.UseSharedMemory,
	}
}
