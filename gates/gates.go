package gates

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
)

type GateType string

const (
	GateFalsePositive  GateType = "false_positive"
	GateExploitVerify  GateType = "exploit_verify"
	GatePathDiscovery  GateType = "path_discovery"
	GateSeverityConfirm GateType = "severity_confirm"
	GateScopeCheck     GateType = "scope_check"
	GateComplianceCheck GateType = "compliance_check"
)

var AllGateTypes = []GateType{
	GateFalsePositive, GateExploitVerify, GatePathDiscovery,
	GateSeverityConfirm, GateScopeCheck, GateComplianceCheck,
}

type GateStatus string

const (
	StatusPending     GateStatus = "pending"
	StatusPassed      GateStatus = "passed"
	StatusFailed      GateStatus = "failed"
	StatusSkipped     GateStatus = "skipped"
	StatusNeedsReview GateStatus = "needs_review"
)

type GateConfig struct {
	Type           GateType `json:"type"`
	Enabled        bool     `json:"enabled"`
	AutoApprove    bool     `json:"auto_approve"`
	RequireVotes   int      `json:"require_votes"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	WorkerTypes    []string `json:"worker_types"`
}

type ValidationGate struct {
	ID         string     `json:"id"`
	Type       GateType   `json:"type"`
	FindingID  string     `json:"finding_id"`
	Status     GateStatus `json:"status"`
	Evidence   []Evidence `json:"evidence"`
	Votes      []Vote     `json:"votes"`
	CreatedAt  time.Time  `json:"created_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	Resolution string     `json:"resolution,omitempty"`
}

type Evidence struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"` // screenshot, log, exploit_output, network_capture, code_snippet
	Content   string    `json:"content"`
	Source    string    `json:"source"`
	Timestamp time.Time `json:"timestamp"`
}

type Vote struct {
	WorkerID   string    `json:"worker_id"`
	WorkerType string    `json:"worker_type"`
	Decision   string    `json:"decision"` // confirm, reject, uncertain
	Confidence float64   `json:"confidence"`
	Reasoning  string    `json:"reasoning"`
	Timestamp  time.Time `json:"timestamp"`
}

type GateResult struct {
	Status          GateStatus `json:"status"`
	Confidence      float64    `json:"confidence"`
	ConsensusReason string     `json:"consensus_reason"`
}

type GateStats struct {
	Total       int `json:"total"`
	Passed      int `json:"passed"`
	Failed      int `json:"failed"`
	Pending     int `json:"pending"`
	NeedsReview int `json:"needs_review"`
	Skipped     int `json:"skipped"`
}

type GateEngine struct {
	configs map[GateType]*GateConfig
	gates   map[string]*ValidationGate
	mu      sync.RWMutex
	logger  *slog.Logger
}

func NewGateEngine(configs []GateConfig, logger *slog.Logger) *GateEngine {
	if logger == nil {
		logger = slog.Default()
	}
	e := &GateEngine{
		configs: make(map[GateType]*GateConfig, len(configs)),
		gates:   make(map[string]*ValidationGate),
		logger:  logger,
	}
	for i := range configs {
		c := configs[i]
		e.configs[c.Type] = &c
	}
	return e
}

func (e *GateEngine) CreateGate(gateType GateType, findingID string, initialEvidence []Evidence) *ValidationGate {
	e.mu.Lock()
	defer e.mu.Unlock()

	cfg, ok := e.configs[gateType]
	if !ok || !cfg.Enabled {
		return nil
	}

	for i := range initialEvidence {
		if initialEvidence[i].ID == "" {
			initialEvidence[i].ID = fmt.Sprintf("ev-%s", uuid.New().String()[:8])
		}
		if initialEvidence[i].Timestamp.IsZero() {
			initialEvidence[i].Timestamp = time.Now()
		}
	}

	g := &ValidationGate{
		ID:        fmt.Sprintf("gate-%s", uuid.New().String()[:8]),
		Type:      gateType,
		FindingID: findingID,
		Status:    StatusPending,
		Evidence:  initialEvidence,
		Votes:     []Vote{},
		CreatedAt: time.Now(),
	}
	e.gates[g.ID] = g
	e.logger.Info("gate created", "id", g.ID, "type", gateType, "finding", findingID)
	return g
}

func (e *GateEngine) AddEvidence(gateID string, evidence Evidence) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	g, ok := e.gates[gateID]
	if !ok {
		return fmt.Errorf("gate %s not found", gateID)
	}
	if g.Status != StatusPending && g.Status != StatusNeedsReview {
		return fmt.Errorf("gate %s already resolved (%s)", gateID, g.Status)
	}
	if evidence.ID == "" {
		evidence.ID = fmt.Sprintf("ev-%s", uuid.New().String()[:8])
	}
	if evidence.Timestamp.IsZero() {
		evidence.Timestamp = time.Now()
	}
	g.Evidence = append(g.Evidence, evidence)
	return nil
}

func (e *GateEngine) CastVote(gateID string, vote Vote) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	g, ok := e.gates[gateID]
	if !ok {
		return fmt.Errorf("gate %s not found", gateID)
	}
	if g.Status != StatusPending && g.Status != StatusNeedsReview {
		return fmt.Errorf("gate %s already resolved (%s)", gateID, g.Status)
	}

	cfg := e.configs[g.Type]
	if cfg != nil && len(cfg.WorkerTypes) > 0 {
		allowed := false
		for _, wt := range cfg.WorkerTypes {
			if wt == vote.WorkerType {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("worker type %s not allowed to vote on %s gates", vote.WorkerType, g.Type)
		}
	}

	for _, existing := range g.Votes {
		if existing.WorkerID == vote.WorkerID {
			return fmt.Errorf("worker %s already voted on gate %s", vote.WorkerID, gateID)
		}
	}

	if vote.Timestamp.IsZero() {
		vote.Timestamp = time.Now()
	}
	g.Votes = append(g.Votes, vote)

	e.logger.Info("vote cast", "gate", gateID, "worker", vote.WorkerID, "decision", vote.Decision, "confidence", vote.Confidence)
	return nil
}

func (e *GateEngine) Resolve(gateID string) *GateResult {
	e.mu.Lock()
	defer e.mu.Unlock()

	g, ok := e.gates[gateID]
	if !ok {
		return nil
	}
	if g.Status != StatusPending && g.Status != StatusNeedsReview {
		return &GateResult{Status: g.Status, Confidence: 1.0, ConsensusReason: "already resolved"}
	}

	cfg := e.configs[g.Type]
	result := e.evaluateGateUnlocked(g, cfg)

	g.Status = result.Status
	g.Resolution = result.ConsensusReason
	if result.Status != StatusPending && result.Status != StatusNeedsReview {
		now := time.Now()
		g.ResolvedAt = &now
	}

	e.logger.Info("gate resolved", "id", gateID, "status", result.Status, "confidence", result.Confidence)
	return &result
}

func (e *GateEngine) EvaluateGate(gate *ValidationGate) GateResult {
	e.mu.RLock()
	cfg := e.configs[gate.Type]
	e.mu.RUnlock()
	return e.evaluateGateUnlocked(gate, cfg)
}

func (e *GateEngine) evaluateGateUnlocked(gate *ValidationGate, cfg *GateConfig) GateResult {
	if cfg == nil {
		return GateResult{Status: StatusSkipped, Confidence: 1.0, ConsensusReason: "no config for gate type"}
	}

	if cfg.AutoApprove && len(gate.Votes) >= 1 {
		return GateResult{Status: StatusPassed, Confidence: 0.8, ConsensusReason: "auto-approved with at least one vote"}
	}

	if len(gate.Votes) < cfg.RequireVotes {
		return GateResult{
			Status:          StatusPending,
			Confidence:      0.0,
			ConsensusReason: fmt.Sprintf("need %d votes, have %d", cfg.RequireVotes, len(gate.Votes)),
		}
	}

	var confirms, rejects, uncertain int
	var totalConfidence float64
	for _, v := range gate.Votes {
		switch v.Decision {
		case "confirm":
			confirms++
		case "reject":
			rejects++
		case "uncertain":
			uncertain++
		}
		totalConfidence += v.Confidence
	}
	avgConfidence := totalConfidence / float64(len(gate.Votes))

	total := confirms + rejects + uncertain
	if total == 0 {
		return GateResult{Status: StatusPending, Confidence: 0, ConsensusReason: "no votes cast"}
	}

	if confirms == total {
		return GateResult{Status: StatusPassed, Confidence: avgConfidence, ConsensusReason: "unanimous confirm"}
	}
	if rejects > total/2 {
		return GateResult{Status: StatusFailed, Confidence: avgConfidence, ConsensusReason: fmt.Sprintf("majority reject (%d/%d)", rejects, total)}
	}
	if confirms > total/2 {
		return GateResult{Status: StatusPassed, Confidence: avgConfidence, ConsensusReason: fmt.Sprintf("majority confirm (%d/%d)", confirms, total)}
	}
	return GateResult{Status: StatusNeedsReview, Confidence: avgConfidence, ConsensusReason: fmt.Sprintf("mixed votes: %d confirm, %d reject, %d uncertain", confirms, rejects, uncertain)}
}

func (e *GateEngine) ListPending() []*ValidationGate {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []*ValidationGate
	for _, g := range e.gates {
		if g.Status == StatusPending || g.Status == StatusNeedsReview {
			out = append(out, g)
		}
	}
	return out
}

func (e *GateEngine) ListByFinding(findingID string) []*ValidationGate {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []*ValidationGate
	for _, g := range e.gates {
		if g.FindingID == findingID {
			out = append(out, g)
		}
	}
	return out
}

func (e *GateEngine) GetGate(id string) *ValidationGate {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.gates[id]
}

func (e *GateEngine) Stats() GateStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var s GateStats
	for _, g := range e.gates {
		s.Total++
		switch g.Status {
		case StatusPassed:
			s.Passed++
		case StatusFailed:
			s.Failed++
		case StatusPending:
			s.Pending++
		case StatusNeedsReview:
			s.NeedsReview++
		case StatusSkipped:
			s.Skipped++
		}
	}
	return s
}

func (e *GateEngine) ExpireOverdue() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	expired := 0
	now := time.Now()
	for _, g := range e.gates {
		if g.Status != StatusPending && g.Status != StatusNeedsReview {
			continue
		}
		cfg := e.configs[g.Type]
		if cfg == nil || cfg.TimeoutSeconds <= 0 {
			continue
		}
		deadline := g.CreatedAt.Add(time.Duration(cfg.TimeoutSeconds) * time.Second)
		if now.After(deadline) {
			g.Status = StatusSkipped
			g.Resolution = "expired"
			t := now
			g.ResolvedAt = &t
			expired++
		}
	}
	return expired
}
