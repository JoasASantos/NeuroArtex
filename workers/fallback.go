package workers

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// FallbackStep defines one step in a fallback chain.
type FallbackStep struct {
	EndpointID    string   `json:"endpoint_id"`
	TimeoutMs     int64    `json:"timeout_ms,omitempty"`
	RetryOnErrors []string `json:"retry_on_errors,omitempty"`
}

// FallbackChain defines the ordered sequence of endpoints to try.
type FallbackChain struct {
	Steps        []FallbackStep `json:"steps"`
	MaxRetries   int            `json:"max_retries"`
	RetryDelayMs int            `json:"retry_delay_ms"`
}

// AttemptRecord captures what happened during one attempt.
type AttemptRecord struct {
	EndpointID string        `json:"endpoint_id"`
	StartedAt  time.Time     `json:"started_at"`
	Duration   time.Duration `json:"duration"`
	Error      string        `json:"error,omitempty"`
	Success    bool          `json:"success"`
}

// FallbackResult wraps the final result with the attempt history.
type FallbackResult struct {
	Value    any             `json:"value,omitempty"`
	Attempts []AttemptRecord `json:"attempts"`
}

// FallbackExecutor runs requests through fallback chains.
type FallbackExecutor struct {
	router *ModelRouter
	chains map[WorkerType]*FallbackChain
	mu     sync.RWMutex
	logger *slog.Logger
}

// NewFallbackExecutor creates an executor wired to a router.
func NewFallbackExecutor(router *ModelRouter, logger *slog.Logger) *FallbackExecutor {
	if logger == nil {
		logger = slog.Default()
	}
	return &FallbackExecutor{
		router: router,
		chains: make(map[WorkerType]*FallbackChain),
		logger: logger,
	}
}

// SetChain configures the fallback chain for a worker type.
func (f *FallbackExecutor) SetChain(wtype WorkerType, chain *FallbackChain) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chains[wtype] = chain
}

// GetChain returns the chain for a worker type, or nil.
func (f *FallbackExecutor) GetChain(wtype WorkerType) *FallbackChain {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.chains[wtype]
}

// DefaultChains returns sensible fallback chains per worker type.
func DefaultChains() map[WorkerType]*FallbackChain {
	critical := &FallbackChain{
		Steps: []FallbackStep{
			{EndpointID: "anthropic-opus", TimeoutMs: 120000, RetryOnErrors: []string{"rate_limit", "timeout", "server_error"}},
			{EndpointID: "anthropic-sonnet", TimeoutMs: 60000, RetryOnErrors: []string{"rate_limit", "timeout", "server_error"}},
			{EndpointID: "openai-gpt4", TimeoutMs: 60000, RetryOnErrors: []string{"rate_limit", "timeout"}},
			{EndpointID: "anthropic-haiku", TimeoutMs: 30000, RetryOnErrors: []string{"rate_limit"}},
		},
		MaxRetries:   2,
		RetryDelayMs: 1000,
	}
	standard := &FallbackChain{
		Steps: []FallbackStep{
			{EndpointID: "anthropic-sonnet", TimeoutMs: 60000, RetryOnErrors: []string{"rate_limit", "timeout", "server_error"}},
			{EndpointID: "openai-gpt4", TimeoutMs: 60000, RetryOnErrors: []string{"rate_limit", "timeout"}},
			{EndpointID: "anthropic-haiku", TimeoutMs: 30000, RetryOnErrors: []string{"rate_limit"}},
		},
		MaxRetries:   2,
		RetryDelayMs: 500,
	}
	simple := &FallbackChain{
		Steps: []FallbackStep{
			{EndpointID: "anthropic-haiku", TimeoutMs: 30000, RetryOnErrors: []string{"rate_limit", "timeout"}},
			{EndpointID: "anthropic-sonnet", TimeoutMs: 60000, RetryOnErrors: []string{"rate_limit"}},
		},
		MaxRetries:   3,
		RetryDelayMs: 300,
	}

	return map[WorkerType]*FallbackChain{
		WorkerExploit:     critical,
		WorkerCodeAudit:   critical,
		WorkerBinaryRE:    critical,
		WorkerWebExploit:  critical,
		WorkerADAttack:    critical,
		WorkerEvasion:     critical,
		WorkerRecon:       standard,
		WorkerC2:          standard,
		WorkerMobile:      standard,
		WorkerCloud:       standard,
		WorkerInfra:       standard,
		WorkerPivot:       standard,
		WorkerPersistence: standard,
		WorkerReport:      standard,
		WorkerOSINT:       simple,
		WorkerSocial:      simple,
		WorkerPhishing:    simple,
		WorkerGeneral:     standard,
	}
}

// Execute runs a request through the fallback chain for the given worker type.
// The request function receives the selected endpoint and returns a result or error.
func (f *FallbackExecutor) Execute(
	ctx context.Context,
	wtype WorkerType,
	request func(endpoint *ModelEndpoint) (any, error),
) (*FallbackResult, error) {
	f.mu.RLock()
	chain, hasChain := f.chains[wtype]
	f.mu.RUnlock()

	result := &FallbackResult{}

	if !hasChain || len(chain.Steps) == 0 {
		ep, err := f.router.Route(wtype, nil)
		if err != nil {
			return result, fmt.Errorf("fallback: no chain and routing failed: %w", err)
		}
		return f.tryEndpoint(ctx, ep, request, result)
	}

	for stepIdx, step := range chain.Steps {
		ep, ok := f.router.GetEndpoint(step.EndpointID)
		if !ok || !ep.Healthy.Load() {
			f.logger.Debug("fallback step skipped: endpoint unavailable",
				"step", stepIdx, "endpoint", step.EndpointID)
			continue
		}

		for attempt := 0; attempt <= chain.MaxRetries; attempt++ {
			select {
			case <-ctx.Done():
				return result, ctx.Err()
			default:
			}

			var reqCtx context.Context
			var cancel context.CancelFunc
			if step.TimeoutMs > 0 {
				reqCtx, cancel = context.WithTimeout(ctx, time.Duration(step.TimeoutMs)*time.Millisecond)
			} else {
				reqCtx, cancel = context.WithCancel(ctx)
			}

			rec := AttemptRecord{
				EndpointID: step.EndpointID,
				StartedAt:  time.Now(),
			}

			f.router.AcquireSlot(ep.ID)
			val, err := request(ep)
			rec.Duration = time.Since(rec.StartedAt)
			cancel()

			if err == nil {
				rec.Success = true
				result.Attempts = append(result.Attempts, rec)
				result.Value = val
				f.router.ReportSuccess(ep.ID, rec.Duration.Milliseconds())
				f.logger.Info("fallback: success",
					"endpoint", step.EndpointID, "attempt", attempt, "latency_ms", rec.Duration.Milliseconds())
				return result, nil
			}

			rec.Error = err.Error()
			result.Attempts = append(result.Attempts, rec)
			f.router.ReportError(ep.ID)

			f.logger.Warn("fallback: attempt failed",
				"endpoint", step.EndpointID, "attempt", attempt, "error", err)

			if reqCtx.Err() != nil && ctx.Err() != nil {
				return result, ctx.Err()
			}

			if !isRetryable(err, step.RetryOnErrors) {
				break
			}

			if attempt < chain.MaxRetries && chain.RetryDelayMs > 0 {
				delay := time.Duration(chain.RetryDelayMs*(1<<attempt)) * time.Millisecond
				select {
				case <-ctx.Done():
					return result, ctx.Err()
				case <-time.After(delay):
				}
			}
		}
	}

	// All steps exhausted — try router as last resort.
	ep, err := f.router.Route(wtype, nil)
	if err != nil {
		return result, fmt.Errorf("fallback: all %d steps exhausted: %w", len(chain.Steps), err)
	}
	return f.tryEndpoint(ctx, ep, request, result)
}

func (f *FallbackExecutor) tryEndpoint(
	ctx context.Context,
	ep *ModelEndpoint,
	request func(*ModelEndpoint) (any, error),
	result *FallbackResult,
) (*FallbackResult, error) {
	rec := AttemptRecord{EndpointID: ep.ID, StartedAt: time.Now()}
	f.router.AcquireSlot(ep.ID)
	val, err := request(ep)
	rec.Duration = time.Since(rec.StartedAt)
	if err != nil {
		rec.Error = err.Error()
		result.Attempts = append(result.Attempts, rec)
		f.router.ReportError(ep.ID)
		return result, fmt.Errorf("fallback: final attempt on %s failed: %w", ep.ID, err)
	}
	rec.Success = true
	result.Attempts = append(result.Attempts, rec)
	result.Value = val
	f.router.ReportSuccess(ep.ID, rec.Duration.Milliseconds())
	return result, nil
}

func isRetryable(err error, retryOn []string) bool {
	if len(retryOn) == 0 {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, r := range retryOn {
		if strings.Contains(msg, strings.ToLower(r)) {
			return true
		}
	}
	return false
}
