package workers

import (
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// RouterStrategy determines how the router selects endpoints.
type RouterStrategy string

const (
	StrategyRoundRobin       RouterStrategy = "round_robin"
	StrategyLeastLoaded      RouterStrategy = "least_loaded"
	StrategyCostOptimized    RouterStrategy = "cost_optimized"
	StrategyCapabilityMatch  RouterStrategy = "capability_matched"
	StrategyLatencyOptimized RouterStrategy = "latency_optimized"
)

// ModelEndpoint represents a single LLM API endpoint.
type ModelEndpoint struct {
	ID             string   `json:"id"`
	Provider       string   `json:"provider"`
	Model          string   `json:"model"`
	APIKey         string   `json:"-"`
	BaseURL        string   `json:"base_url,omitempty"`
	MaxConcurrent  int      `json:"max_concurrent"`
	Capabilities   []string `json:"capabilities,omitempty"`
	CurrentLoad    atomic.Int32
	AvgLatencyMs   atomic.Int64
	TotalRequests  atomic.Int64
	TotalErrors    atomic.Int64
	Healthy        atomic.Bool
	lastErrorAt    atomic.Value // time.Time
}

// RoutingRule configures how a worker type selects its model.
type RoutingRule struct {
	WorkerType           WorkerType     `json:"worker_type"`
	Strategy             RouterStrategy `json:"strategy"`
	PreferredProviders   []string       `json:"preferred_providers,omitempty"`
	RequiredCapabilities []string       `json:"required_capabilities,omitempty"`
	MaxCostPerToken      float64        `json:"max_cost_per_token,omitempty"`
	MaxLatencyMs         int64          `json:"max_latency_ms,omitempty"`
}

// ModelRouter selects the best endpoint for a given worker type.
type ModelRouter struct {
	mu              sync.RWMutex
	endpoints       map[string]*ModelEndpoint
	rules           map[WorkerType]*RoutingRule
	defaultStrategy RouterStrategy
	rrIndex         atomic.Uint64
}

// NewModelRouter creates a router with the given default strategy.
func NewModelRouter(defaultStrategy RouterStrategy) *ModelRouter {
	if defaultStrategy == "" {
		defaultStrategy = StrategyLeastLoaded
	}
	return &ModelRouter{
		endpoints:       make(map[string]*ModelEndpoint),
		rules:           make(map[WorkerType]*RoutingRule),
		defaultStrategy: defaultStrategy,
	}
}

// AddEndpoint registers a model endpoint.
func (r *ModelRouter) AddEndpoint(ep *ModelEndpoint) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ep.Healthy.Store(true)
	r.endpoints[ep.ID] = ep
}

// RemoveEndpoint unregisters an endpoint.
func (r *ModelRouter) RemoveEndpoint(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.endpoints, id)
}

// AddRule sets a routing rule for a worker type.
func (r *ModelRouter) AddRule(rule *RoutingRule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules[rule.WorkerType] = rule
}

// Route selects the best endpoint for the given worker type and required capabilities.
func (r *ModelRouter) Route(wtype WorkerType, requiredCaps []string) (*ModelEndpoint, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	strategy := r.defaultStrategy
	rule, hasRule := r.rules[wtype]
	if hasRule && rule.Strategy != "" {
		strategy = rule.Strategy
	}

	candidates := r.filterCandidates(wtype, requiredCaps, rule)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("router: no healthy endpoint for worker type %s", wtype)
	}

	switch strategy {
	case StrategyRoundRobin:
		return r.roundRobin(candidates), nil
	case StrategyLeastLoaded:
		return r.leastLoaded(candidates), nil
	case StrategyCostOptimized:
		return r.costOptimized(candidates), nil
	case StrategyCapabilityMatch:
		return r.capabilityMatch(candidates, requiredCaps), nil
	case StrategyLatencyOptimized:
		return r.latencyOptimized(candidates), nil
	default:
		return r.leastLoaded(candidates), nil
	}
}

func (r *ModelRouter) filterCandidates(wtype WorkerType, requiredCaps []string, rule *RoutingRule) []*ModelEndpoint {
	var out []*ModelEndpoint
	for _, ep := range r.endpoints {
		if !ep.Healthy.Load() {
			continue
		}
		if ep.MaxConcurrent > 0 && int(ep.CurrentLoad.Load()) >= ep.MaxConcurrent {
			continue
		}
		if !hasCaps(ep.Capabilities, requiredCaps) {
			continue
		}
		if rule != nil {
			if rule.MaxLatencyMs > 0 && ep.AvgLatencyMs.Load() > rule.MaxLatencyMs {
				continue
			}
			if len(rule.RequiredCapabilities) > 0 && !hasCaps(ep.Capabilities, rule.RequiredCapabilities) {
				continue
			}
		}
		out = append(out, ep)
	}

	if rule != nil && len(rule.PreferredProviders) > 0 {
		preferred := filterByProvider(out, rule.PreferredProviders)
		if len(preferred) > 0 {
			return preferred
		}
	}
	return out
}

func (r *ModelRouter) roundRobin(eps []*ModelEndpoint) *ModelEndpoint {
	idx := r.rrIndex.Add(1)
	return eps[int(idx-1)%len(eps)]
}

func (r *ModelRouter) leastLoaded(eps []*ModelEndpoint) *ModelEndpoint {
	best := eps[0]
	bestLoad := best.CurrentLoad.Load()
	for _, ep := range eps[1:] {
		load := ep.CurrentLoad.Load()
		if load < bestLoad {
			best = ep
			bestLoad = load
		}
	}
	return best
}

var modelCostTier = map[string]int{
	"claude-haiku-5-5":  1,
	"claude-sonnet-5-6": 2,
	"claude-fable-5-2":  3,
	"claude-opus-5-6":   4,
	"gpt-4o-mini":       1,
	"gpt-4o":            2,
	"gpt-4.1":           3,
	"o3":                4,
	"gemini-2.5-flash":  1,
	"gemini-2.5-pro":    3,
	"deepseek-chat":     1,
	"deepseek-reasoner": 2,
}

func (r *ModelRouter) costOptimized(eps []*ModelEndpoint) *ModelEndpoint {
	best := eps[0]
	bestCost := costTier(best.Model)
	for _, ep := range eps[1:] {
		c := costTier(ep.Model)
		if c < bestCost {
			best = ep
			bestCost = c
		}
	}
	return best
}

func costTier(model string) int {
	if t, ok := modelCostTier[model]; ok {
		return t
	}
	return 5
}

func (r *ModelRouter) capabilityMatch(eps []*ModelEndpoint, caps []string) *ModelEndpoint {
	best := eps[0]
	bestScore := capScore(best, caps)
	bestLoad := best.CurrentLoad.Load()
	for _, ep := range eps[1:] {
		s := capScore(ep, caps)
		if s > bestScore || (s == bestScore && ep.CurrentLoad.Load() < bestLoad) {
			best = ep
			bestScore = s
			bestLoad = ep.CurrentLoad.Load()
		}
	}
	return best
}

func capScore(ep *ModelEndpoint, caps []string) int {
	score := 0
	for _, c := range caps {
		for _, ec := range ep.Capabilities {
			if ec == c {
				score++
				break
			}
		}
	}
	return score
}

func (r *ModelRouter) latencyOptimized(eps []*ModelEndpoint) *ModelEndpoint {
	best := eps[0]
	bestLat := best.AvgLatencyMs.Load()
	if bestLat == 0 {
		bestLat = math.MaxInt64
	}
	for _, ep := range eps[1:] {
		lat := ep.AvgLatencyMs.Load()
		if lat == 0 {
			lat = math.MaxInt64
		}
		if lat < bestLat {
			best = ep
			bestLat = lat
		}
	}
	return best
}

// ReportSuccess updates stats after a successful request.
func (r *ModelRouter) ReportSuccess(endpointID string, latencyMs int64) {
	r.mu.RLock()
	ep, ok := r.endpoints[endpointID]
	r.mu.RUnlock()
	if !ok {
		return
	}
	ep.TotalRequests.Add(1)
	ep.CurrentLoad.Add(-1)
	total := ep.TotalRequests.Load()
	if total > 0 {
		oldAvg := ep.AvgLatencyMs.Load()
		newAvg := oldAvg + (latencyMs-oldAvg)/total
		ep.AvgLatencyMs.Store(newAvg)
	}
}

// ReportError increments error count and marks unhealthy above threshold.
func (r *ModelRouter) ReportError(endpointID string) {
	r.mu.RLock()
	ep, ok := r.endpoints[endpointID]
	r.mu.RUnlock()
	if !ok {
		return
	}
	ep.TotalErrors.Add(1)
	ep.CurrentLoad.Add(-1)
	now := time.Now()
	ep.lastErrorAt.Store(now)

	total := ep.TotalRequests.Load() + ep.TotalErrors.Load()
	if total > 5 {
		errorRate := float64(ep.TotalErrors.Load()) / float64(total)
		if errorRate > 0.5 {
			ep.Healthy.Store(false)
		}
	}
}

// AcquireSlot increments load before dispatching a request.
func (r *ModelRouter) AcquireSlot(endpointID string) {
	r.mu.RLock()
	ep, ok := r.endpoints[endpointID]
	r.mu.RUnlock()
	if ok {
		ep.CurrentLoad.Add(1)
	}
}

// HealthCheck re-enables endpoints that have recovered.
func (r *ModelRouter) HealthCheck() {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ep := range r.endpoints {
		if ep.Healthy.Load() {
			continue
		}
		if v := ep.lastErrorAt.Load(); v != nil {
			lastErr := v.(time.Time)
			if time.Since(lastErr) > 60*time.Second {
				ep.Healthy.Store(true)
				ep.TotalErrors.Store(0)
				ep.TotalRequests.Store(0)
			}
		}
	}
}

// Endpoints returns a snapshot of all registered endpoints.
func (r *ModelRouter) Endpoints() []ModelEndpoint {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ModelEndpoint, 0, len(r.endpoints))
	for _, ep := range r.endpoints {
		cpy := ModelEndpoint{
			ID:            ep.ID,
			Provider:      ep.Provider,
			Model:         ep.Model,
			BaseURL:       ep.BaseURL,
			MaxConcurrent: ep.MaxConcurrent,
			Capabilities:  ep.Capabilities,
		}
		cpy.CurrentLoad.Store(ep.CurrentLoad.Load())
		cpy.AvgLatencyMs.Store(ep.AvgLatencyMs.Load())
		cpy.TotalRequests.Store(ep.TotalRequests.Load())
		cpy.TotalErrors.Store(ep.TotalErrors.Load())
		cpy.Healthy.Store(ep.Healthy.Load())
		out = append(out, cpy)
	}
	return out
}

// GetEndpoint returns a specific endpoint by ID.
func (r *ModelRouter) GetEndpoint(id string) (*ModelEndpoint, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ep, ok := r.endpoints[id]
	return ep, ok
}

func hasCaps(have, need []string) bool {
	for _, n := range need {
		found := false
		for _, h := range have {
			if h == n {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func filterByProvider(eps []*ModelEndpoint, providers []string) []*ModelEndpoint {
	var out []*ModelEndpoint
	for _, ep := range eps {
		for _, p := range providers {
			if ep.Provider == p {
				out = append(out, ep)
				break
			}
		}
	}
	return out
}
