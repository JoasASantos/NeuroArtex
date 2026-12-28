package workers

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
)

// OrchestratorConfig configures the orchestrator.
type OrchestratorConfig struct {
	Pool           PoolConfig             `json:"pool"`
	AutoScale      bool                   `json:"auto_scale"`
	MinWorkers     map[WorkerType]int     `json:"min_workers"`
	ModelOverrides map[WorkerType]ModelAssignment `json:"model_overrides"`
}

// DefaultOrchestratorConfig returns a production-ready configuration.
func DefaultOrchestratorConfig() OrchestratorConfig {
	return OrchestratorConfig{
		Pool:      DefaultPoolConfig(),
		AutoScale: true,
		MinWorkers: map[WorkerType]int{
			WorkerRecon:     2,
			WorkerExploit:   1,
			WorkerReport:    1,
			WorkerGeneral:   1,
		},
	}
}

// Orchestrator manages the lifecycle of workers and tasks, providing
// higher-level coordination for multi-phase security testing workflows.
type Orchestrator struct {
	config OrchestratorConfig
	pool   *Pool
	models *ModelRegistry
	logger *slog.Logger

	workflows map[string]*Workflow
	mu        sync.RWMutex
	ctx       context.Context
	cancel    context.CancelFunc
}

// Workflow represents a multi-step security testing workflow.
type Workflow struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Steps     []WorkflowStep `json:"steps"`
	Status    string         `json:"status"`
	CreatedAt time.Time      `json:"created_at"`
	StartedAt *time.Time     `json:"started_at,omitempty"`
	DoneAt    *time.Time     `json:"done_at,omitempty"`
	Results   []any          `json:"results,omitempty"`
}

// WorkflowStep is a single step in a workflow.
type WorkflowStep struct {
	Name        string     `json:"name"`
	WorkerType  WorkerType `json:"worker_type"`
	TaskPayload map[string]any `json:"task_payload"`
	DependsOn   []string   `json:"depends_on,omitempty"`
	Status      string     `json:"status"`
	Result      any        `json:"result,omitempty"`
}

// NewOrchestrator creates and starts an orchestrator.
func NewOrchestrator(config OrchestratorConfig, logger *slog.Logger) *Orchestrator {
	if logger == nil {
		logger = slog.Default()
	}
	models := NewModelRegistry()
	for wt, ma := range config.ModelOverrides {
		models.Set(wt, ma)
	}
	pool := NewPool(config.Pool, models, logger)
	ctx, cancel := context.WithCancel(context.Background())
	o := &Orchestrator{
		config:    config,
		pool:      pool,
		models:    models,
		logger:    logger,
		workflows: make(map[string]*Workflow),
		ctx:       ctx,
		cancel:    cancel,
	}
	o.ensureMinWorkers()
	if config.AutoScale {
		go o.autoScaleLoop()
	}
	return o
}

func (o *Orchestrator) ensureMinWorkers() {
	for wt, min := range o.config.MinWorkers {
		current := 0
		for _, w := range o.pool.Workers() {
			if w.Type == wt {
				current++
			}
		}
		for i := current; i < min; i++ {
			if _, err := o.pool.SpawnWorker(wt); err != nil {
				o.logger.Error("failed to spawn min worker", "type", wt, "error", err)
				break
			}
		}
	}
}

func (o *Orchestrator) autoScaleLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-o.ctx.Done():
			return
		case <-ticker.C:
			o.ensureMinWorkers()
		}
	}
}

// SubmitTask creates and submits a task.
func (o *Orchestrator) SubmitTask(wtype WorkerType, payload map[string]any, priority int) (*Task, error) {
	task := &Task{
		ID:         fmt.Sprintf("task-%s", uuid.New().String()[:8]),
		Type:       wtype,
		Priority:   priority,
		Payload:    payload,
		CreatedAt:  time.Now(),
		Status:     "queued",
		MaxRetries: 3,
	}
	if err := o.pool.Submit(task); err != nil {
		return nil, err
	}
	return task, nil
}

// CreateWorkflow creates a new multi-step workflow.
func (o *Orchestrator) CreateWorkflow(name string, steps []WorkflowStep) *Workflow {
	wf := &Workflow{
		ID:        fmt.Sprintf("wf-%s", uuid.New().String()[:8]),
		Name:      name,
		Steps:     steps,
		Status:    "created",
		CreatedAt: time.Now(),
	}
	for i := range wf.Steps {
		wf.Steps[i].Status = "pending"
	}
	o.mu.Lock()
	o.workflows[wf.ID] = wf
	o.mu.Unlock()
	return wf
}

// RunWorkflow executes a workflow, respecting step dependencies.
func (o *Orchestrator) RunWorkflow(ctx context.Context, workflowID string) error {
	o.mu.RLock()
	wf, ok := o.workflows[workflowID]
	o.mu.RUnlock()
	if !ok {
		return fmt.Errorf("workflow %s not found", workflowID)
	}

	now := time.Now()
	wf.StartedAt = &now
	wf.Status = "running"

	completed := make(map[string]bool)
	for {
		allDone := true
		anyProgress := false
		for i := range wf.Steps {
			step := &wf.Steps[i]
			if step.Status == "completed" || step.Status == "error" {
				continue
			}
			allDone = false

			depsOK := true
			for _, dep := range step.DependsOn {
				if !completed[dep] {
					depsOK = false
					break
				}
			}
			if !depsOK || step.Status == "running" {
				continue
			}

			step.Status = "running"
			anyProgress = true
			task, err := o.SubmitTask(step.WorkerType, step.TaskPayload, 5)
			if err != nil {
				step.Status = "error"
				step.Result = map[string]string{"error": err.Error()}
				continue
			}

			// Wait for task completion with timeout
			deadline := time.After(o.config.Pool.TaskTimeout)
			for {
				select {
				case <-ctx.Done():
					wf.Status = "cancelled"
					return ctx.Err()
				case <-deadline:
					step.Status = "error"
					step.Result = map[string]string{"error": "timeout"}
					goto nextStep
				case <-time.After(500 * time.Millisecond):
					if task.Status == "completed" || task.Status == "error" {
						step.Status = task.Status
						step.Result = task.Result
						if task.Status == "completed" {
							completed[step.Name] = true
						}
						goto nextStep
					}
				}
			}
		nextStep:
		}

		if allDone {
			break
		}
		if !anyProgress {
			select {
			case <-ctx.Done():
				wf.Status = "cancelled"
				return ctx.Err()
			case <-time.After(1 * time.Second):
			}
		}
	}

	doneAt := time.Now()
	wf.DoneAt = &doneAt
	wf.Status = "completed"
	for _, step := range wf.Steps {
		if step.Status == "error" {
			wf.Status = "completed_with_errors"
			break
		}
	}
	return nil
}

// GetWorkflow returns a workflow by ID.
func (o *Orchestrator) GetWorkflow(id string) (*Workflow, error) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	wf, ok := o.workflows[id]
	if !ok {
		return nil, fmt.Errorf("workflow %s not found", id)
	}
	return wf, nil
}

// ListWorkflows returns all workflows.
func (o *Orchestrator) ListWorkflows() []*Workflow {
	o.mu.RLock()
	defer o.mu.RUnlock()
	out := make([]*Workflow, 0, len(o.workflows))
	for _, wf := range o.workflows {
		out = append(out, wf)
	}
	return out
}

// Pool returns the underlying worker pool.
func (o *Orchestrator) Pool() *Pool { return o.pool }

// Models returns the model registry.
func (o *Orchestrator) Models() *ModelRegistry { return o.models }

// Shutdown gracefully stops the orchestrator.
func (o *Orchestrator) Shutdown() {
	o.cancel()
	o.pool.Shutdown()
}
