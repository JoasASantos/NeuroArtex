package workers

import "sync"

// ModelAssignment maps a worker type to a preferred LLM model and fallbacks.
type ModelAssignment struct {
	Primary   string   `json:"primary"`
	Fallbacks []string `json:"fallbacks,omitempty"`
	MaxTokens int      `json:"max_tokens,omitempty"`
	Reasoning string   `json:"reasoning,omitempty"` // "low", "medium", "high", "max"
}

// DefaultModelMap provides opinionated model assignments per worker type.
// Workers that need deep reasoning (exploit, binary_re) get the most capable
// models; high-volume low-complexity tasks (recon, osint) use faster models.
var DefaultModelMap = map[WorkerType]ModelAssignment{
	WorkerRecon:       {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-haiku-5-5"}, MaxTokens: 8192, Reasoning: "medium"},
	WorkerExploit:     {Primary: "claude-opus-5-6", Fallbacks: []string{"claude-sonnet-5-6"}, MaxTokens: 16384, Reasoning: "high"},
	WorkerC2:          {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-opus-5-6"}, MaxTokens: 8192, Reasoning: "medium"},
	WorkerMobile:      {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-opus-5-6"}, MaxTokens: 16384, Reasoning: "high"},
	WorkerReport:      {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-haiku-5-5"}, MaxTokens: 32768, Reasoning: "medium"},
	WorkerCodeAudit:   {Primary: "claude-opus-5-6", Fallbacks: []string{"claude-sonnet-5-6"}, MaxTokens: 32768, Reasoning: "max"},
	WorkerOSINT:       {Primary: "claude-haiku-5-5", Fallbacks: []string{"claude-sonnet-5-6"}, MaxTokens: 8192, Reasoning: "low"},
	WorkerSocial:      {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-haiku-5-5"}, MaxTokens: 8192, Reasoning: "medium"},
	WorkerCloud:       {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-opus-5-6"}, MaxTokens: 16384, Reasoning: "high"},
	WorkerInfra:       {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-opus-5-6"}, MaxTokens: 16384, Reasoning: "high"},
	WorkerBinaryRE:    {Primary: "claude-opus-5-6", Fallbacks: []string{"claude-fable-5-2"}, MaxTokens: 32768, Reasoning: "max"},
	WorkerWebExploit:  {Primary: "claude-opus-5-6", Fallbacks: []string{"claude-sonnet-5-6"}, MaxTokens: 16384, Reasoning: "high"},
	WorkerADAttack:    {Primary: "claude-opus-5-6", Fallbacks: []string{"claude-sonnet-5-6"}, MaxTokens: 16384, Reasoning: "high"},
	WorkerPhishing:    {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-haiku-5-5"}, MaxTokens: 8192, Reasoning: "medium"},
	WorkerPivot:       {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-opus-5-6"}, MaxTokens: 8192, Reasoning: "medium"},
	WorkerPersistence: {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-opus-5-6"}, MaxTokens: 8192, Reasoning: "high"},
	WorkerEvasion:     {Primary: "claude-opus-5-6", Fallbacks: []string{"claude-fable-5-2"}, MaxTokens: 16384, Reasoning: "max"},
	WorkerGeneral:     {Primary: "claude-sonnet-5-6", Fallbacks: []string{"claude-haiku-5-5", "claude-opus-5-6"}, MaxTokens: 16384, Reasoning: "medium"},
}

// ModelRegistry holds the runtime model assignments, allowing operators to
// override defaults via config.
type ModelRegistry struct {
	mu          sync.RWMutex
	assignments map[WorkerType]ModelAssignment
}

// NewModelRegistry creates a registry seeded with DefaultModelMap.
func NewModelRegistry() *ModelRegistry {
	r := &ModelRegistry{assignments: make(map[WorkerType]ModelAssignment, len(DefaultModelMap))}
	for k, v := range DefaultModelMap {
		r.assignments[k] = v
	}
	return r
}

// Get returns the model assignment for a worker type.
func (r *ModelRegistry) Get(wt WorkerType) ModelAssignment {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if a, ok := r.assignments[wt]; ok {
		return a
	}
	return r.assignments[WorkerGeneral]
}

// Set overrides the model assignment for a worker type.
func (r *ModelRegistry) Set(wt WorkerType, a ModelAssignment) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.assignments[wt] = a
}

// All returns a snapshot of all assignments.
func (r *ModelRegistry) All() map[WorkerType]ModelAssignment {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[WorkerType]ModelAssignment, len(r.assignments))
	for k, v := range r.assignments {
		out[k] = v
	}
	return out
}

// ResolveModel returns the model string to use for a worker, trying primary
// then fallbacks, using the provided availability check function.
func (r *ModelRegistry) ResolveModel(wt WorkerType, isAvailable func(string) bool) string {
	a := r.Get(wt)
	if isAvailable == nil || isAvailable(a.Primary) {
		return a.Primary
	}
	for _, fb := range a.Fallbacks {
		if isAvailable(fb) {
			return fb
		}
	}
	return a.Primary
}
