package planner

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
)

type Phase string

const (
	PhaseReconnaissance Phase = "reconnaissance"
	PhaseWeaponization  Phase = "weaponization"
	PhaseDelivery       Phase = "delivery"
	PhaseExploitation   Phase = "exploitation"
	PhaseInstallation   Phase = "installation"
	PhaseC2             Phase = "command_and_control"
	PhaseActions        Phase = "actions_on_objectives"
	PhaseCleanup        Phase = "cleanup"
)

var PhaseOrder = []Phase{
	PhaseReconnaissance, PhaseWeaponization, PhaseDelivery,
	PhaseExploitation, PhaseInstallation, PhaseC2,
	PhaseActions, PhaseCleanup,
}

type StepStatus string

const (
	StepPending    StepStatus = "pending"
	StepRunning    StepStatus = "running"
	StepCompleted  StepStatus = "completed"
	StepFailed     StepStatus = "failed"
	StepSkipped    StepStatus = "skipped"
	StepBlocked    StepStatus = "blocked"
)

type EngagementType string

const (
	EngagementNetwork  EngagementType = "network"
	EngagementWeb      EngagementType = "web"
	EngagementAPI      EngagementType = "api"
	EngagementMobile   EngagementType = "mobile"
	EngagementCloud    EngagementType = "cloud"
	EngagementAD       EngagementType = "active_directory"
	EngagementFull     EngagementType = "full"
)

type ToolRef struct {
	Name       string            `json:"name"`
	Command    string            `json:"command,omitempty"`
	Args       map[string]string `json:"args,omitempty"`
	WorkerType string            `json:"worker_type,omitempty"`
}

type Step struct {
	ID          string     `json:"id"`
	Phase       Phase      `json:"phase"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Status      StepStatus `json:"status"`
	Tools       []ToolRef  `json:"tools"`
	DependsOn   []string   `json:"depends_on,omitempty"`
	Output      string     `json:"output,omitempty"`
	Findings    []string   `json:"findings,omitempty"`
	GateIDs     []string   `json:"gate_ids,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Error       string     `json:"error,omitempty"`
	RetryCount  int        `json:"retry_count"`
	MaxRetries  int        `json:"max_retries"`
}

type Plan struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	EngagementType EngagementType `json:"engagement_type"`
	Target         string         `json:"target"`
	Scope          []string       `json:"scope"`
	Steps          []*Step        `json:"steps"`
	CurrentPhase   Phase          `json:"current_phase"`
	Status         string         `json:"status"` // planning, running, paused, completed, failed
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	Memory         PlanMemory     `json:"memory"`
}

type PlanMemory struct {
	Discoveries   []string          `json:"discoveries"`
	Credentials   []string          `json:"credentials"`
	AccessPaths   []string          `json:"access_paths"`
	Pivots        []string          `json:"pivots"`
	CustomData    map[string]string `json:"custom_data"`
}

type PlanStats struct {
	Total     int `json:"total"`
	Pending   int `json:"pending"`
	Running   int `json:"running"`
	Completed int `json:"completed"`
	Failed    int `json:"failed"`
	Skipped   int `json:"skipped"`
	Blocked   int `json:"blocked"`
}

type KillChainPlanner struct {
	plans  map[string]*Plan
	mu     sync.RWMutex
	logger *slog.Logger
}

func NewKillChainPlanner(logger *slog.Logger) *KillChainPlanner {
	if logger == nil {
		logger = slog.Default()
	}
	return &KillChainPlanner{
		plans:  make(map[string]*Plan),
		logger: logger,
	}
}

func (p *KillChainPlanner) CreatePlan(name string, engType EngagementType, target string, scope []string) *Plan {
	p.mu.Lock()
	defer p.mu.Unlock()

	plan := &Plan{
		ID:             fmt.Sprintf("plan-%s", uuid.New().String()[:8]),
		Name:           name,
		EngagementType: engType,
		Target:         target,
		Scope:          scope,
		Steps:          []*Step{},
		CurrentPhase:   PhaseReconnaissance,
		Status:         "planning",
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
		Memory: PlanMemory{
			CustomData: make(map[string]string),
		},
	}

	tmpl := GetTemplate(engType)
	if tmpl != nil {
		for _, ts := range tmpl.Steps {
			step := &Step{
				ID:          fmt.Sprintf("step-%s", uuid.New().String()[:8]),
				Phase:       ts.Phase,
				Name:        ts.Name,
				Description: ts.Description,
				Status:      StepPending,
				Tools:       ts.Tools,
				MaxRetries:  2,
			}
			plan.Steps = append(plan.Steps, step)
		}
	}

	p.plans[plan.ID] = plan
	p.logger.Info("plan created", "id", plan.ID, "type", engType, "target", target, "steps", len(plan.Steps))
	return plan
}

func (p *KillChainPlanner) AddStep(planID string, step *Step) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	plan, ok := p.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	if step.ID == "" {
		step.ID = fmt.Sprintf("step-%s", uuid.New().String()[:8])
	}
	if step.Status == "" {
		step.Status = StepPending
	}
	plan.Steps = append(plan.Steps, step)
	plan.UpdatedAt = time.Now()
	return nil
}

func (p *KillChainPlanner) StartPlan(planID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	plan, ok := p.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	plan.Status = "running"
	plan.UpdatedAt = time.Now()
	p.logger.Info("plan started", "id", planID)
	return nil
}

func (p *KillChainPlanner) AdvanceStep(planID, stepID string, status StepStatus, output string, findings []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	plan, ok := p.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}

	for _, s := range plan.Steps {
		if s.ID == stepID {
			s.Status = status
			s.Output = output
			s.Findings = append(s.Findings, findings...)
			now := time.Now()
			if status == StepRunning && s.StartedAt == nil {
				s.StartedAt = &now
			}
			if status == StepCompleted || status == StepFailed || status == StepSkipped {
				s.CompletedAt = &now
			}
			plan.UpdatedAt = now
			p.updatePhase(plan)
			p.logger.Info("step advanced", "plan", planID, "step", stepID, "status", status)
			return nil
		}
	}
	return fmt.Errorf("step %s not found in plan %s", stepID, planID)
}

func (p *KillChainPlanner) updatePhase(plan *Plan) {
	phaseComplete := make(map[Phase]bool)
	for _, phase := range PhaseOrder {
		phaseComplete[phase] = true
	}

	for _, s := range plan.Steps {
		if s.Status != StepCompleted && s.Status != StepSkipped {
			phaseComplete[s.Phase] = false
		}
	}

	for _, phase := range PhaseOrder {
		if !phaseComplete[phase] {
			plan.CurrentPhase = phase
			return
		}
	}
	plan.Status = "completed"
}

func (p *KillChainPlanner) GetNextSteps(planID string) []*Step {
	p.mu.RLock()
	defer p.mu.RUnlock()

	plan, ok := p.plans[planID]
	if !ok {
		return nil
	}

	completedIDs := make(map[string]bool)
	for _, s := range plan.Steps {
		if s.Status == StepCompleted || s.Status == StepSkipped {
			completedIDs[s.ID] = true
		}
	}

	var ready []*Step
	for _, s := range plan.Steps {
		if s.Status != StepPending {
			continue
		}
		if s.Phase != plan.CurrentPhase {
			continue
		}
		depsOK := true
		for _, dep := range s.DependsOn {
			if !completedIDs[dep] {
				depsOK = false
				break
			}
		}
		if depsOK {
			ready = append(ready, s)
		}
	}
	return ready
}

func (p *KillChainPlanner) AddDiscovery(planID, discovery string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	plan, ok := p.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	plan.Memory.Discoveries = append(plan.Memory.Discoveries, discovery)
	plan.UpdatedAt = time.Now()
	return nil
}

func (p *KillChainPlanner) AddCredential(planID, cred string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	plan, ok := p.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	plan.Memory.Credentials = append(plan.Memory.Credentials, cred)
	plan.UpdatedAt = time.Now()
	return nil
}

func (p *KillChainPlanner) AddAccessPath(planID, path string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	plan, ok := p.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	plan.Memory.AccessPaths = append(plan.Memory.AccessPaths, path)
	plan.UpdatedAt = time.Now()
	return nil
}

func (p *KillChainPlanner) GetPlan(id string) *Plan {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.plans[id]
}

func (p *KillChainPlanner) ListPlans() []*Plan {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []*Plan
	for _, pl := range p.plans {
		out = append(out, pl)
	}
	return out
}

func (p *KillChainPlanner) PlanStats(planID string) *PlanStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	plan, ok := p.plans[planID]
	if !ok {
		return nil
	}
	var s PlanStats
	for _, step := range plan.Steps {
		s.Total++
		switch step.Status {
		case StepPending:
			s.Pending++
		case StepRunning:
			s.Running++
		case StepCompleted:
			s.Completed++
		case StepFailed:
			s.Failed++
		case StepSkipped:
			s.Skipped++
		case StepBlocked:
			s.Blocked++
		}
	}
	return &s
}
