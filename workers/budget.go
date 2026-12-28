package workers

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

type BudgetConfig struct {
	EngagementID    string             `json:"engagement_id"`
	MaxBudgetUSD    float64            `json:"max_budget_usd"`
	WarnThresholdPct float64           `json:"warn_threshold_pct"`
	OnExhausted     string             `json:"on_exhausted"`
	FallbackToModel string             `json:"fallback_to_model,omitempty"`
	PerModelLimits  map[string]float64 `json:"per_model_limits,omitempty"`
	Enabled         bool               `json:"enabled"`
}

type TokenUsage struct {
	ModelID          string     `json:"model_id"`
	Provider         string     `json:"provider"`
	InputTokens      int64      `json:"input_tokens"`
	OutputTokens     int64      `json:"output_tokens"`
	EstimatedCostUSD float64    `json:"estimated_cost_usd"`
	Timestamp        time.Time  `json:"timestamp"`
	WorkerType       WorkerType `json:"worker_type"`
	TaskID           string     `json:"task_id"`
}

type ModelPricing struct {
	Model               string  `json:"model"`
	Provider            string  `json:"provider"`
	InputCostPer1M      float64 `json:"input_cost_per_1m"`
	OutputCostPer1M     float64 `json:"output_cost_per_1m"`
	CachedInputCostPer1M float64 `json:"cached_input_cost_per_1m"`
}

type BudgetCallbacks struct {
	OnWarn      func(engagementID string, pctUsed float64, remainingUSD float64)
	OnExhausted func(engagementID string, action string)
	OnPaused    func(engagementID string)
	OnResumed   func(engagementID string)
}

type BudgetStatus struct {
	EngagementID    string               `json:"engagement_id"`
	TotalBudgetUSD  float64              `json:"total_budget_usd"`
	SpentUSD        float64              `json:"spent_usd"`
	RemainingUSD    float64              `json:"remaining_usd"`
	PctUsed         float64              `json:"pct_used"`
	IsPaused        bool                 `json:"is_paused"`
	IsWarning       bool                 `json:"is_warning"`
	ByModel         map[string]ModelSpend `json:"by_model"`
	ByWorker        map[string]float64   `json:"by_worker"`
	TotalInputTokens  int64              `json:"total_input_tokens"`
	TotalOutputTokens int64              `json:"total_output_tokens"`
}

type ModelSpend struct {
	Model        string  `json:"model"`
	SpentUSD     float64 `json:"spent_usd"`
	LimitUSD     float64 `json:"limit_usd"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
}

type BudgetManager struct {
	mu        sync.RWMutex
	configs   map[string]*BudgetConfig
	usage     map[string][]TokenUsage
	pricing   map[string]*ModelPricing
	paused    map[string]bool
	callbacks BudgetCallbacks
}

func NewBudgetManager() *BudgetManager {
	bm := &BudgetManager{
		configs: make(map[string]*BudgetConfig),
		usage:   make(map[string][]TokenUsage),
		pricing: make(map[string]*ModelPricing),
		paused:  make(map[string]bool),
	}
	for _, p := range defaultPricing() {
		bm.pricing[p.Model] = &p
	}
	return bm
}

func defaultPricing() []ModelPricing {
	return []ModelPricing{
		{Model: "claude-opus-5-6", Provider: "anthropic", InputCostPer1M: 15.00, OutputCostPer1M: 75.00, CachedInputCostPer1M: 1.50},
		{Model: "claude-sonnet-5-6", Provider: "anthropic", InputCostPer1M: 3.00, OutputCostPer1M: 15.00, CachedInputCostPer1M: 0.30},
		{Model: "claude-fable-5-2", Provider: "anthropic", InputCostPer1M: 5.00, OutputCostPer1M: 25.00, CachedInputCostPer1M: 0.50},
		{Model: "claude-haiku-5-5", Provider: "anthropic", InputCostPer1M: 0.80, OutputCostPer1M: 4.00, CachedInputCostPer1M: 0.08},
		{Model: "gpt-4.1", Provider: "openai", InputCostPer1M: 2.00, OutputCostPer1M: 8.00, CachedInputCostPer1M: 0.50},
		{Model: "gpt-4o", Provider: "openai", InputCostPer1M: 2.50, OutputCostPer1M: 10.00, CachedInputCostPer1M: 1.25},
		{Model: "gpt-4o-mini", Provider: "openai", InputCostPer1M: 0.15, OutputCostPer1M: 0.60, CachedInputCostPer1M: 0.075},
		{Model: "o3", Provider: "openai", InputCostPer1M: 10.00, OutputCostPer1M: 40.00, CachedInputCostPer1M: 2.50},
		{Model: "gemini-2.5-pro", Provider: "google", InputCostPer1M: 1.25, OutputCostPer1M: 10.00, CachedInputCostPer1M: 0.315},
		{Model: "gemini-2.5-flash", Provider: "google", InputCostPer1M: 0.15, OutputCostPer1M: 0.60, CachedInputCostPer1M: 0.0375},
		{Model: "deepseek-chat", Provider: "deepseek", InputCostPer1M: 0.27, OutputCostPer1M: 1.10, CachedInputCostPer1M: 0.07},
		{Model: "deepseek-reasoner", Provider: "deepseek", InputCostPer1M: 0.55, OutputCostPer1M: 2.19, CachedInputCostPer1M: 0.14},
	}
}

func (bm *BudgetManager) SetCallbacks(cb BudgetCallbacks) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.callbacks = cb
}

func (bm *BudgetManager) SetConfig(config *BudgetConfig) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	if config.WarnThresholdPct == 0 {
		config.WarnThresholdPct = 80
	}
	if config.OnExhausted == "" {
		config.OnExhausted = "pause"
	}
	bm.configs[config.EngagementID] = config
}

func (bm *BudgetManager) GetConfig(engagementID string) (*BudgetConfig, bool) {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	c, ok := bm.configs[engagementID]
	return c, ok
}

func (bm *BudgetManager) RemoveConfig(engagementID string) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	delete(bm.configs, engagementID)
	delete(bm.usage, engagementID)
	delete(bm.paused, engagementID)
}

func (bm *BudgetManager) RecordUsage(u TokenUsage) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()

	if u.EstimatedCostUSD == 0 {
		if p, ok := bm.pricing[u.ModelID]; ok {
			u.EstimatedCostUSD = float64(u.InputTokens)/1_000_000*p.InputCostPer1M +
				float64(u.OutputTokens)/1_000_000*p.OutputCostPer1M
		}
	}
	if u.Timestamp.IsZero() {
		u.Timestamp = time.Now()
	}

	engID := ""
	for id := range bm.configs {
		engID = id
		break
	}
	if u.TaskID != "" {
		for id := range bm.configs {
			engID = id
		}
	}

	for id, cfg := range bm.configs {
		if !cfg.Enabled {
			continue
		}

		bm.usage[id] = append(bm.usage[id], u)
		totalSpent := bm.calcSpent(id)

		if cfg.PerModelLimits != nil {
			if limit, hasLimit := cfg.PerModelLimits[u.ModelID]; hasLimit {
				modelSpent := bm.calcModelSpent(id, u.ModelID)
				if modelSpent > limit {
					return fmt.Errorf("per-model budget exceeded for %s: spent $%.2f of $%.2f limit", u.ModelID, modelSpent, limit)
				}
			}
		}

		if totalSpent >= cfg.MaxBudgetUSD {
			if bm.callbacks.OnExhausted != nil {
				bm.callbacks.OnExhausted(id, cfg.OnExhausted)
			}
			if cfg.OnExhausted == "pause" {
				bm.paused[id] = true
				if bm.callbacks.OnPaused != nil {
					bm.callbacks.OnPaused(id)
				}
			}
			return fmt.Errorf("budget exhausted for engagement %s: spent $%.2f of $%.2f", id, totalSpent, cfg.MaxBudgetUSD)
		}

		pctUsed := (totalSpent / cfg.MaxBudgetUSD) * 100
		if pctUsed >= cfg.WarnThresholdPct {
			remaining := cfg.MaxBudgetUSD - totalSpent
			if bm.callbacks.OnWarn != nil {
				bm.callbacks.OnWarn(id, pctUsed, remaining)
			}
		}
	}
	_ = engID

	return nil
}

func (bm *BudgetManager) calcSpent(engagementID string) float64 {
	var total float64
	for _, u := range bm.usage[engagementID] {
		total += u.EstimatedCostUSD
	}
	return total
}

func (bm *BudgetManager) calcModelSpent(engagementID, model string) float64 {
	var total float64
	for _, u := range bm.usage[engagementID] {
		if u.ModelID == model {
			total += u.EstimatedCostUSD
		}
	}
	return total
}

func (bm *BudgetManager) GetStatus(engagementID string) *BudgetStatus {
	bm.mu.RLock()
	defer bm.mu.RUnlock()

	cfg, ok := bm.configs[engagementID]
	if !ok {
		return &BudgetStatus{EngagementID: engagementID}
	}

	spent := bm.calcSpent(engagementID)
	remaining := cfg.MaxBudgetUSD - spent
	if remaining < 0 {
		remaining = 0
	}
	pctUsed := 0.0
	if cfg.MaxBudgetUSD > 0 {
		pctUsed = (spent / cfg.MaxBudgetUSD) * 100
	}

	byModel := make(map[string]ModelSpend)
	byWorker := make(map[string]float64)
	var totalIn, totalOut int64

	for _, u := range bm.usage[engagementID] {
		ms := byModel[u.ModelID]
		ms.Model = u.ModelID
		ms.SpentUSD += u.EstimatedCostUSD
		ms.InputTokens += u.InputTokens
		ms.OutputTokens += u.OutputTokens
		if cfg.PerModelLimits != nil {
			ms.LimitUSD = cfg.PerModelLimits[u.ModelID]
		}
		byModel[u.ModelID] = ms

		byWorker[string(u.WorkerType)] += u.EstimatedCostUSD
		totalIn += u.InputTokens
		totalOut += u.OutputTokens
	}

	return &BudgetStatus{
		EngagementID:      engagementID,
		TotalBudgetUSD:    cfg.MaxBudgetUSD,
		SpentUSD:          spent,
		RemainingUSD:      remaining,
		PctUsed:           pctUsed,
		IsPaused:          bm.paused[engagementID],
		IsWarning:         pctUsed >= cfg.WarnThresholdPct,
		ByModel:           byModel,
		ByWorker:          byWorker,
		TotalInputTokens:  totalIn,
		TotalOutputTokens: totalOut,
	}
}

func (bm *BudgetManager) IsPaused(engagementID string) bool {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	return bm.paused[engagementID]
}

func (bm *BudgetManager) Pause(engagementID string) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.paused[engagementID] = true
	if bm.callbacks.OnPaused != nil {
		bm.callbacks.OnPaused(engagementID)
	}
}

func (bm *BudgetManager) Resume(engagementID string) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.paused[engagementID] = false
	if bm.callbacks.OnResumed != nil {
		bm.callbacks.OnResumed(engagementID)
	}
}

func (bm *BudgetManager) CanSpend(engagementID string, estimatedCostUSD float64) bool {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	cfg, ok := bm.configs[engagementID]
	if !ok || !cfg.Enabled {
		return true
	}
	if bm.paused[engagementID] {
		return false
	}
	spent := bm.calcSpent(engagementID)
	return (spent + estimatedCostUSD) <= cfg.MaxBudgetUSD
}

func (bm *BudgetManager) EstimateCost(model string, inputTokens, outputTokens int64) float64 {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	p, ok := bm.pricing[model]
	if !ok {
		return 0
	}
	return float64(inputTokens)/1_000_000*p.InputCostPer1M +
		float64(outputTokens)/1_000_000*p.OutputCostPer1M
}

func (bm *BudgetManager) GetPricing(model string) (*ModelPricing, bool) {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	p, ok := bm.pricing[model]
	return p, ok
}

func (bm *BudgetManager) SetPricing(pricing *ModelPricing) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.pricing[pricing.Model] = pricing
}

func (bm *BudgetManager) SuggestCheaperModel(currentModel string, engagementID string) (string, float64) {
	bm.mu.RLock()
	defer bm.mu.RUnlock()

	currentPricing, ok := bm.pricing[currentModel]
	if !ok {
		return "", 0
	}
	currentCost := currentPricing.InputCostPer1M + currentPricing.OutputCostPer1M

	type candidate struct {
		model string
		cost  float64
	}
	var candidates []candidate
	for model, p := range bm.pricing {
		if model == currentModel {
			continue
		}
		totalCost := p.InputCostPer1M + p.OutputCostPer1M
		if totalCost < currentCost {
			candidates = append(candidates, candidate{model: model, cost: totalCost})
		}
	}

	if len(candidates) == 0 {
		return "", 0
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].cost > candidates[j].cost
	})

	cfg, hasCfg := bm.configs[engagementID]
	if hasCfg && cfg.PerModelLimits != nil {
		for _, c := range candidates {
			limit, hasLimit := cfg.PerModelLimits[c.model]
			if !hasLimit {
				savings := ((currentCost - c.cost) / currentCost) * 100
				return c.model, savings
			}
			spent := bm.calcModelSpent(engagementID, c.model)
			if spent < limit {
				savings := ((currentCost - c.cost) / currentCost) * 100
				return c.model, savings
			}
		}
	} else {
		savings := ((currentCost - candidates[0].cost) / currentCost) * 100
		return candidates[0].model, savings
	}

	return "", 0
}

func (bm *BudgetManager) GetSpendingReport(engagementID string) map[string]interface{} {
	status := bm.GetStatus(engagementID)
	report := map[string]interface{}{
		"engagement_id":      status.EngagementID,
		"total_budget":       status.TotalBudgetUSD,
		"spent":              status.SpentUSD,
		"remaining":          status.RemainingUSD,
		"pct_used":           status.PctUsed,
		"is_paused":          status.IsPaused,
		"is_warning":         status.IsWarning,
		"by_model":           status.ByModel,
		"by_worker":          status.ByWorker,
		"total_input_tokens":  status.TotalInputTokens,
		"total_output_tokens": status.TotalOutputTokens,
	}
	return report
}

func (bm *BudgetManager) ResetUsage(engagementID string) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.usage[engagementID] = nil
	bm.paused[engagementID] = false
}
