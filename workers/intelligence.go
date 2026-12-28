package workers

import (
	"fmt"
	"math"
	"sync"
	"time"
)

const StrategyIntelligent RouterStrategy = "intelligent"

type TaskComplexity string

const (
	ComplexityTrivial  TaskComplexity = "trivial"
	ComplexitySimple   TaskComplexity = "simple"
	ComplexityModerate TaskComplexity = "moderate"
	ComplexityComplex  TaskComplexity = "complex"
	ComplexityExpert   TaskComplexity = "expert"
)

type TaskContext struct {
	WorkerType        WorkerType     `json:"worker_type"`
	Phase             string         `json:"phase"`
	Target            string         `json:"target"`
	Platform          string         `json:"platform"`
	Complexity        TaskComplexity `json:"complexity"`
	RequiresReasoning bool           `json:"requires_reasoning"`
	RequiresCodeGen   bool           `json:"requires_code_gen"`
	RequiresCreativity bool          `json:"requires_creativity"`
	PreviousAttempts  int            `json:"previous_attempts"`
	Budget            string         `json:"budget"`
	CustomOverride    string         `json:"custom_override,omitempty"`
}

type ModelProfile struct {
	Model             string   `json:"model"`
	Provider          string   `json:"provider"`
	Strengths         []string `json:"strengths"`
	WeaknessesList    []string `json:"weaknesses"`
	CostTier          int      `json:"cost_tier"`
	SpeedTier         int      `json:"speed_tier"`
	ReasoningTier     int      `json:"reasoning_tier"`
	CodeTier          int      `json:"code_tier"`
	CreativityTier    int      `json:"creativity_tier"`
	MaxContext        int      `json:"max_context"`
	SupportsFunctions bool     `json:"supports_functions"`
}

type TaskResult struct {
	WorkerType WorkerType `json:"worker_type"`
	ModelUsed  string     `json:"model_used"`
	TaskType   string     `json:"task_type"`
	Success    bool       `json:"success"`
	Quality    int        `json:"quality"`
	LatencyMs  int64      `json:"latency_ms"`
	TokensUsed int        `json:"tokens_used"`
	Timestamp  time.Time  `json:"timestamp"`
}

type ModelRecommendation struct {
	Primary          *ModelEndpoint   `json:"primary"`
	Reason           string           `json:"reason"`
	Confidence       float64          `json:"confidence"`
	Alternatives     []*ModelEndpoint `json:"alternatives,omitempty"`
	EstimatedCost    string           `json:"estimated_cost"`
	EstimatedLatency string           `json:"estimated_latency"`
}

type ModelStats struct {
	Model        string  `json:"model"`
	TotalTasks   int     `json:"total_tasks"`
	SuccessRate  float64 `json:"success_rate"`
	AvgQuality   float64 `json:"avg_quality"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
	AvgTokens    float64 `json:"avg_tokens"`
}

type ModelIntelligence struct {
	router        *ModelRouter
	mu            sync.RWMutex
	overrides     map[string]string
	taskHistory   []TaskResult
	modelProfiles map[string]*ModelProfile
	enabled       bool
}

func NewModelIntelligence(router *ModelRouter) *ModelIntelligence {
	mi := &ModelIntelligence{
		router:        router,
		overrides:     make(map[string]string),
		taskHistory:   make([]TaskResult, 0, 1000),
		modelProfiles: make(map[string]*ModelProfile),
		enabled:       false,
	}
	mi.registerDefaults()
	return mi
}

func (mi *ModelIntelligence) Enable()        { mi.mu.Lock(); mi.enabled = true; mi.mu.Unlock() }
func (mi *ModelIntelligence) Disable()       { mi.mu.Lock(); mi.enabled = false; mi.mu.Unlock() }
func (mi *ModelIntelligence) IsEnabled() bool { mi.mu.RLock(); defer mi.mu.RUnlock(); return mi.enabled }

func (mi *ModelIntelligence) SetOverride(workerID string, model string) {
	mi.mu.Lock()
	defer mi.mu.Unlock()
	mi.overrides[workerID] = model
}

func (mi *ModelIntelligence) ClearOverride(workerID string) {
	mi.mu.Lock()
	defer mi.mu.Unlock()
	delete(mi.overrides, workerID)
}

func (mi *ModelIntelligence) GetOverride(workerID string) (string, bool) {
	mi.mu.RLock()
	defer mi.mu.RUnlock()
	m, ok := mi.overrides[workerID]
	return m, ok
}

func (mi *ModelIntelligence) ListOverrides() map[string]string {
	mi.mu.RLock()
	defer mi.mu.RUnlock()
	out := make(map[string]string, len(mi.overrides))
	for k, v := range mi.overrides {
		out[k] = v
	}
	return out
}

func (mi *ModelIntelligence) SelectModel(ctx TaskContext) (*ModelRecommendation, error) {
	if ctx.CustomOverride != "" {
		return mi.findByModel(ctx.CustomOverride, "user-specified model override")
	}

	mi.mu.RLock()
	override, hasOverride := mi.overrides[string(ctx.WorkerType)]
	enabled := mi.enabled
	mi.mu.RUnlock()

	if hasOverride {
		return mi.findByModel(override, "runtime manual override for worker")
	}

	if !enabled {
		ep, err := mi.router.Route(ctx.WorkerType, nil)
		if err != nil {
			return nil, err
		}
		return &ModelRecommendation{
			Primary:    ep,
			Reason:     "intelligent selection disabled, using default router",
			Confidence: 0.5,
		}, nil
	}

	return mi.intelligentSelect(ctx)
}

func (mi *ModelIntelligence) findByModel(model string, reason string) (*ModelRecommendation, error) {
	endpoints := mi.router.Endpoints()
	for _, ep := range endpoints {
		if ep.Model == model {
			return &ModelRecommendation{
				Primary:    ep,
				Reason:     reason,
				Confidence: 1.0,
			}, nil
		}
	}
	return nil, fmt.Errorf("model %q not found in registered endpoints", model)
}

func (mi *ModelIntelligence) intelligentSelect(ctx TaskContext) (*ModelRecommendation, error) {
	endpoints := mi.router.Endpoints()
	if len(endpoints) == 0 {
		return nil, fmt.Errorf("no endpoints registered")
	}

	mi.mu.RLock()
	profiles := mi.modelProfiles
	mi.mu.RUnlock()

	type scored struct {
		ep    *ModelEndpoint
		score float64
		why   string
	}

	var candidates []scored
	budgetCap := budgetToCostCap(ctx.Budget)

	for _, ep := range endpoints {
		if !ep.Healthy.Load() {
			continue
		}

		profile, hasProfile := profiles[ep.Model]
		if !hasProfile {
			profile = &ModelProfile{CostTier: 3, SpeedTier: 3, ReasoningTier: 3, CodeTier: 3, CreativityTier: 3}
		}

		if budgetCap > 0 && profile.CostTier > budgetCap {
			continue
		}

		if ctx.Complexity == ComplexityExpert && profile.ReasoningTier < 4 {
			continue
		}

		score := 50.0
		reason := "balanced"

		if ctx.RequiresReasoning {
			score += float64(profile.ReasoningTier) * 15
			if profile.ReasoningTier >= 4 {
				reason = "strong reasoning needed"
			}
		} else {
			score += float64(profile.ReasoningTier) * 5
		}

		if ctx.RequiresCodeGen {
			score += float64(profile.CodeTier) * 12
			if profile.CodeTier >= 4 {
				reason = "code generation task"
			}
		} else {
			score += float64(profile.CodeTier) * 3
		}

		if ctx.RequiresCreativity {
			score += float64(profile.CreativityTier) * 12
			if profile.CreativityTier >= 4 {
				reason = "creative approach needed"
			}
		} else {
			score += float64(profile.CreativityTier) * 3
		}

		score += phaseBonus(ctx.Phase, profile)

		if ctx.PreviousAttempts > 0 {
			escalation := math.Min(float64(ctx.PreviousAttempts)*8, 30)
			score += float64(profile.ReasoningTier) * escalation / 5
			if ctx.PreviousAttempts > 2 {
				reason = fmt.Sprintf("escalated after %d failed attempts", ctx.PreviousAttempts)
			}
		}

		switch ctx.Complexity {
		case ComplexityTrivial:
			score += float64(profile.SpeedTier) * 10
			score -= float64(profile.CostTier) * 5
		case ComplexitySimple:
			score += float64(profile.SpeedTier) * 6
			score -= float64(profile.CostTier) * 3
		case ComplexityModerate:
			// balanced
		case ComplexityComplex:
			score += float64(profile.ReasoningTier) * 8
		case ComplexityExpert:
			score += float64(profile.ReasoningTier) * 12
		}

		switch ctx.Budget {
		case "low":
			score -= float64(profile.CostTier) * 10
		case "medium":
			score -= float64(profile.CostTier) * 4
		case "unlimited":
			score += float64(profile.ReasoningTier) * 5
		}

		candidates = append(candidates, scored{ep: ep, score: score, why: reason})
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("no suitable endpoint for context (budget=%s, complexity=%s)", ctx.Budget, ctx.Complexity)
	}

	// Sort by score descending.
	for i := 1; i < len(candidates); i++ {
		for j := i; j > 0 && candidates[j].score > candidates[j-1].score; j-- {
			candidates[j], candidates[j-1] = candidates[j-1], candidates[j]
		}
	}

	best := candidates[0]
	rec := &ModelRecommendation{
		Primary:    best.ep,
		Reason:     best.why,
		Confidence: math.Min(best.score/200.0, 1.0),
	}

	if len(candidates) > 1 {
		for _, c := range candidates[1:] {
			if len(rec.Alternatives) >= 3 {
				break
			}
			rec.Alternatives = append(rec.Alternatives, c.ep)
		}
	}

	rec.EstimatedCost = estimateCost(best.ep.Model)
	rec.EstimatedLatency = estimateLatency(best.ep.Model)

	return rec, nil
}

func (mi *ModelIntelligence) RecordResult(result TaskResult) {
	mi.mu.Lock()
	defer mi.mu.Unlock()
	if result.Timestamp.IsZero() {
		result.Timestamp = time.Now()
	}
	mi.taskHistory = append(mi.taskHistory, result)
	if len(mi.taskHistory) > 5000 {
		mi.taskHistory = mi.taskHistory[len(mi.taskHistory)-2500:]
	}
}

func (mi *ModelIntelligence) GetModelStats() map[string]ModelStats {
	mi.mu.RLock()
	defer mi.mu.RUnlock()

	agg := make(map[string]*struct {
		total, success, qualitySum, latencySum, tokenSum int
	})

	for _, r := range mi.taskHistory {
		s, ok := agg[r.ModelUsed]
		if !ok {
			s = &struct{ total, success, qualitySum, latencySum, tokenSum int }{}
			agg[r.ModelUsed] = s
		}
		s.total++
		if r.Success {
			s.success++
		}
		s.qualitySum += r.Quality
		s.latencySum += int(r.LatencyMs)
		s.tokenSum += r.TokensUsed
	}

	out := make(map[string]ModelStats, len(agg))
	for model, s := range agg {
		out[model] = ModelStats{
			Model:        model,
			TotalTasks:   s.total,
			SuccessRate:  float64(s.success) / float64(s.total),
			AvgQuality:   float64(s.qualitySum) / float64(s.total),
			AvgLatencyMs: float64(s.latencySum) / float64(s.total),
			AvgTokens:    float64(s.tokenSum) / float64(s.total),
		}
	}
	return out
}

func (mi *ModelIntelligence) SuggestModelChange(workerType WorkerType) *ModelRecommendation {
	mi.mu.RLock()
	defer mi.mu.RUnlock()

	type perf struct {
		model      string
		success    int
		total      int
		qualitySum int
	}
	perModel := map[string]*perf{}
	cutoff := time.Now().Add(-24 * time.Hour)

	for _, r := range mi.taskHistory {
		if r.WorkerType != workerType || r.Timestamp.Before(cutoff) {
			continue
		}
		p, ok := perModel[r.ModelUsed]
		if !ok {
			p = &perf{model: r.ModelUsed}
			perModel[r.ModelUsed] = p
		}
		p.total++
		if r.Success {
			p.success++
		}
		p.qualitySum += r.Quality
	}

	if len(perModel) < 2 {
		return nil
	}

	var bestModel string
	bestScore := -1.0
	for model, p := range perModel {
		if p.total < 3 {
			continue
		}
		score := (float64(p.success)/float64(p.total))*50 + (float64(p.qualitySum)/float64(p.total))*10
		if score > bestScore {
			bestScore = score
			bestModel = model
		}
	}

	if bestModel == "" {
		return nil
	}

	endpoints := mi.router.Endpoints()
	for _, ep := range endpoints {
		if ep.Model == bestModel {
			return &ModelRecommendation{
				Primary:    ep,
				Reason:     fmt.Sprintf("best performing model for %s workers in last 24h", workerType),
				Confidence: math.Min(bestScore/100, 1.0),
			}
		}
	}
	return nil
}

func (mi *ModelIntelligence) GetProfileFor(model string) *ModelProfile {
	mi.mu.RLock()
	defer mi.mu.RUnlock()
	p, ok := mi.modelProfiles[model]
	if !ok {
		return nil
	}
	cpy := *p
	return &cpy
}

func (mi *ModelIntelligence) registerDefaults() {
	defaults := []ModelProfile{
		{Model: "claude-opus-5-6", Provider: "anthropic", ReasoningTier: 5, CodeTier: 4, CreativityTier: 5, SpeedTier: 2, CostTier: 5, MaxContext: 200000, SupportsFunctions: true},
		{Model: "claude-sonnet-5-6", Provider: "anthropic", ReasoningTier: 4, CodeTier: 5, CreativityTier: 4, SpeedTier: 3, CostTier: 3, MaxContext: 200000, SupportsFunctions: true},
		{Model: "claude-fable-5-2", Provider: "anthropic", ReasoningTier: 4, CodeTier: 4, CreativityTier: 5, SpeedTier: 3, CostTier: 4, MaxContext: 200000, SupportsFunctions: true},
		{Model: "claude-haiku-5-5", Provider: "anthropic", ReasoningTier: 2, CodeTier: 3, CreativityTier: 2, SpeedTier: 5, CostTier: 1, MaxContext: 200000, SupportsFunctions: true},
		{Model: "gpt-4.1", Provider: "openai", ReasoningTier: 4, CodeTier: 4, CreativityTier: 3, SpeedTier: 3, CostTier: 4, MaxContext: 128000, SupportsFunctions: true},
		{Model: "gpt-4o", Provider: "openai", ReasoningTier: 3, CodeTier: 4, CreativityTier: 3, SpeedTier: 4, CostTier: 3, MaxContext: 128000, SupportsFunctions: true},
		{Model: "gpt-4o-mini", Provider: "openai", ReasoningTier: 2, CodeTier: 3, CreativityTier: 2, SpeedTier: 5, CostTier: 1, MaxContext: 128000, SupportsFunctions: true},
		{Model: "o3", Provider: "openai", ReasoningTier: 5, CodeTier: 3, CreativityTier: 3, SpeedTier: 1, CostTier: 5, MaxContext: 200000, SupportsFunctions: true},
		{Model: "gemini-2.5-pro", Provider: "google", ReasoningTier: 4, CodeTier: 4, CreativityTier: 3, SpeedTier: 3, CostTier: 3, MaxContext: 1000000, SupportsFunctions: true},
		{Model: "gemini-2.5-flash", Provider: "google", ReasoningTier: 2, CodeTier: 3, CreativityTier: 2, SpeedTier: 5, CostTier: 1, MaxContext: 1000000, SupportsFunctions: true},
		{Model: "deepseek-chat", Provider: "deepseek", ReasoningTier: 3, CodeTier: 4, CreativityTier: 2, SpeedTier: 4, CostTier: 1, MaxContext: 64000, SupportsFunctions: true},
		{Model: "deepseek-reasoner", Provider: "deepseek", ReasoningTier: 4, CodeTier: 4, CreativityTier: 2, SpeedTier: 2, CostTier: 2, MaxContext: 64000, SupportsFunctions: true},
	}

	for i := range defaults {
		p := &defaults[i]
		if p.ReasoningTier >= 4 {
			p.Strengths = append(p.Strengths, "reasoning")
		}
		if p.CodeTier >= 4 {
			p.Strengths = append(p.Strengths, "code_generation")
		}
		if p.CreativityTier >= 4 {
			p.Strengths = append(p.Strengths, "creativity")
		}
		if p.SpeedTier >= 4 {
			p.Strengths = append(p.Strengths, "speed")
		}
		if p.CostTier <= 2 {
			p.Strengths = append(p.Strengths, "cost")
		}
		if p.MaxContext >= 200000 {
			p.Strengths = append(p.Strengths, "long_context")
		}

		if p.ReasoningTier <= 2 {
			p.WeaknessesList = append(p.WeaknessesList, "reasoning")
		}
		if p.CodeTier <= 2 {
			p.WeaknessesList = append(p.WeaknessesList, "code_generation")
		}
		if p.SpeedTier <= 2 {
			p.WeaknessesList = append(p.WeaknessesList, "speed")
		}

		mi.modelProfiles[p.Model] = p
	}
}

func phaseBonus(phase string, profile *ModelProfile) float64 {
	switch phase {
	case "recon", "discovery":
		return float64(profile.SpeedTier)*6 - float64(profile.CostTier)*4
	case "weaponization", "delivery":
		return float64(profile.CodeTier)*8 + float64(profile.CreativityTier)*4
	case "exploitation":
		return float64(profile.ReasoningTier)*10 + float64(profile.CodeTier)*6
	case "installation", "persistence":
		return float64(profile.CodeTier)*8 + float64(profile.ReasoningTier)*4
	case "c2":
		return float64(profile.CodeTier) * 6
	case "actions", "collection", "exfiltration":
		return float64(profile.ReasoningTier)*6 + float64(profile.CreativityTier)*4
	case "cleanup":
		return float64(profile.SpeedTier) * 5
	default:
		return 0
	}
}

func budgetToCostCap(budget string) int {
	switch budget {
	case "low":
		return 2
	case "medium":
		return 4
	case "high":
		return 5
	case "unlimited":
		return 0
	default:
		return 0
	}
}

func estimateCost(model string) string {
	costs := map[string]string{
		"claude-opus-5-6":   "$0.075/1K",
		"claude-sonnet-5-6": "$0.015/1K",
		"claude-fable-5-2":  "$0.025/1K",
		"claude-haiku-5-5":  "$0.001/1K",
		"gpt-4.1":           "$0.030/1K",
		"gpt-4o":            "$0.010/1K",
		"gpt-4o-mini":       "$0.001/1K",
		"o3":                "$0.060/1K",
		"gemini-2.5-pro":    "$0.007/1K",
		"gemini-2.5-flash":  "$0.001/1K",
		"deepseek-chat":     "$0.001/1K",
		"deepseek-reasoner": "$0.003/1K",
	}
	if c, ok := costs[model]; ok {
		return c
	}
	return "unknown"
}

func estimateLatency(model string) string {
	latencies := map[string]string{
		"claude-opus-5-6":   "8-15s",
		"claude-sonnet-5-6": "3-8s",
		"claude-fable-5-2":  "4-10s",
		"claude-haiku-5-5":  "1-3s",
		"gpt-4.1":           "5-12s",
		"gpt-4o":            "2-6s",
		"gpt-4o-mini":       "1-3s",
		"o3":                "15-60s",
		"gemini-2.5-pro":    "3-10s",
		"gemini-2.5-flash":  "1-3s",
		"deepseek-chat":     "2-5s",
		"deepseek-reasoner": "5-15s",
	}
	if l, ok := latencies[model]; ok {
		return l
	}
	return "unknown"
}
