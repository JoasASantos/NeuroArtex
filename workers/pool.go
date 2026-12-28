package workers

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// PoolConfig configures the worker pool.
type PoolConfig struct {
	MaxWorkers     int            `json:"max_workers"`
	MaxPerType     int            `json:"max_per_type"`
	TaskQueueSize  int            `json:"task_queue_size"`
	TaskTimeout    time.Duration  `json:"task_timeout"`
	DrainTimeout   time.Duration  `json:"drain_timeout"`
}

// DefaultPoolConfig returns sensible defaults.
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		MaxWorkers:    32,
		MaxPerType:    8,
		TaskQueueSize: 256,
		TaskTimeout:   10 * time.Minute,
		DrainTimeout:  30 * time.Second,
	}
}

// Pool manages a fleet of workers and dispatches tasks to them.
type Pool struct {
	config   PoolConfig
	models   *ModelRegistry
	workers  map[string]Worker
	taskCh   chan *Task
	mu       sync.RWMutex
	ctx      context.Context
	cancel   context.CancelFunc
	logger   *slog.Logger
	wg       sync.WaitGroup
}

// NewPool creates a worker pool with the given configuration.
func NewPool(config PoolConfig, models *ModelRegistry, logger *slog.Logger) *Pool {
	if models == nil {
		models = NewModelRegistry()
	}
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{
		config:  config,
		models:  models,
		workers: make(map[string]Worker),
		taskCh:  make(chan *Task, config.TaskQueueSize),
		ctx:     ctx,
		cancel:  cancel,
		logger:  logger,
	}
}

// SpawnWorker creates and registers a new worker of the given type.
func (p *Pool) SpawnWorker(wtype WorkerType) (Worker, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.workers) >= p.config.MaxWorkers {
		return nil, fmt.Errorf("pool: max workers (%d) reached", p.config.MaxWorkers)
	}

	count := 0
	for _, w := range p.workers {
		if w.Type() == wtype {
			count++
		}
	}
	if count >= p.config.MaxPerType {
		return nil, fmt.Errorf("pool: max workers per type (%d) reached for %s", p.config.MaxPerType, wtype)
	}

	model := p.models.ResolveModel(wtype, nil)
	w := NewBaseWorker(wtype, model, p.logger)
	p.workers[w.ID()] = w

	p.wg.Add(1)
	go p.runWorker(w)

	p.logger.Info("spawned worker", "id", w.ID(), "type", wtype, "model", model)
	return w, nil
}

func (p *Pool) runWorker(w *BaseWorker) {
	defer p.wg.Done()
	ctx := w.WithContext(p.ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case task, ok := <-p.taskCh:
			if !ok {
				return
			}
			if task.Type != w.Type() && task.Type != WorkerGeneral {
				p.taskCh <- task
				continue
			}
			taskCtx, taskCancel := context.WithTimeout(ctx, p.config.TaskTimeout)
			err := w.Execute(taskCtx, task)
			taskCancel()
			if err != nil {
				task.Error = err.Error()
				p.logger.Error("task failed", "worker", w.ID(), "task", task.ID, "error", err)
			}
		}
	}
}

// Submit enqueues a task for processing.
func (p *Pool) Submit(task *Task) error {
	if task.Status == "" {
		task.Status = "queued"
	}
	select {
	case p.taskCh <- task:
		return nil
	default:
		return fmt.Errorf("pool: task queue full (%d)", p.config.TaskQueueSize)
	}
}

// Workers returns info about all workers.
func (p *Pool) Workers() []WorkerInfo {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]WorkerInfo, 0, len(p.workers))
	for _, w := range p.workers {
		out = append(out, w.Info())
	}
	return out
}

// StopWorker stops a specific worker by ID.
func (p *Pool) StopWorker(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	w, ok := p.workers[id]
	if !ok {
		return fmt.Errorf("pool: worker %s not found", id)
	}
	w.Stop()
	delete(p.workers, id)
	return nil
}

// Shutdown stops all workers and waits for them to finish.
func (p *Pool) Shutdown() {
	p.cancel()
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(p.config.DrainTimeout):
		p.logger.Warn("pool drain timeout, forcing shutdown")
	}
	close(p.taskCh)
}

// ActiveCount returns the number of workers currently executing tasks.
func (p *Pool) ActiveCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	count := 0
	for _, w := range p.workers {
		if w.State() == StateRunning {
			count++
		}
	}
	return count
}

// WorkerCount returns the total number of workers.
func (p *Pool) WorkerCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.workers)
}
