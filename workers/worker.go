package workers

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// Worker is the interface every worker specialization implements.
type Worker interface {
	ID() string
	Type() WorkerType
	State() WorkerState
	Execute(ctx context.Context, task *Task) error
	Stop()
	Info() WorkerInfo
}

// BaseWorker provides the common implementation shared by all workers.
type BaseWorker struct {
	id        string
	wtype     WorkerType
	model     string
	state     atomic.Value // WorkerState
	taskCount atomic.Int64
	startedAt time.Time
	lastTask  atomic.Value // *time.Time
	cancel    context.CancelFunc
	mu        sync.Mutex
	logger    *slog.Logger
}

// NewBaseWorker creates a new base worker with the given type and model.
func NewBaseWorker(wtype WorkerType, model string, logger *slog.Logger) *BaseWorker {
	w := &BaseWorker{
		id:        fmt.Sprintf("w-%s-%s", wtype, uuid.New().String()[:8]),
		wtype:     wtype,
		model:     model,
		startedAt: time.Now(),
		logger:    logger,
	}
	w.state.Store(StateIdle)
	return w
}

func (w *BaseWorker) ID() string        { return w.id }
func (w *BaseWorker) Type() WorkerType  { return w.wtype }
func (w *BaseWorker) Model() string     { return w.model }

func (w *BaseWorker) State() WorkerState {
	return w.state.Load().(WorkerState)
}

func (w *BaseWorker) SetState(s WorkerState) {
	w.state.Store(s)
}

func (w *BaseWorker) Info() WorkerInfo {
	info := WorkerInfo{
		ID:        w.id,
		Type:      w.wtype,
		State:     w.State(),
		Model:     w.model,
		TaskCount: int(w.taskCount.Load()),
		StartedAt: w.startedAt,
	}
	if lt := w.lastTask.Load(); lt != nil {
		t := lt.(*time.Time)
		info.LastTask = t
	}
	return info
}

func (w *BaseWorker) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
	}
	w.SetState(StateStopped)
}

// Execute runs a task. Specializations should override this by embedding
// BaseWorker and calling RecordTaskStart/RecordTaskComplete.
func (w *BaseWorker) Execute(ctx context.Context, task *Task) error {
	w.RecordTaskStart(task)
	defer w.RecordTaskComplete(task)
	w.logger.Info("executing task", "worker", w.id, "task", task.ID, "type", task.Type)
	return nil
}

// RecordTaskStart marks the beginning of task execution.
func (w *BaseWorker) RecordTaskStart(task *Task) {
	w.SetState(StateRunning)
	now := time.Now()
	task.StartedAt = &now
	task.Status = "running"
}

// RecordTaskComplete marks a task as finished and updates counters.
func (w *BaseWorker) RecordTaskComplete(task *Task) {
	w.taskCount.Add(1)
	now := time.Now()
	w.lastTask.Store(&now)
	task.CompletedAt = &now
	if task.Error != "" {
		task.Status = "error"
	} else {
		task.Status = "completed"
	}
	w.SetState(StateIdle)
}

// WithContext creates a cancellable context for the worker.
func (w *BaseWorker) WithContext(parent context.Context) context.Context {
	w.mu.Lock()
	defer w.mu.Unlock()
	ctx, cancel := context.WithCancel(parent)
	w.cancel = cancel
	return ctx
}
