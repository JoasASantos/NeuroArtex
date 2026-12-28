package workers

import (
	"fmt"
	"sync"
	"time"
)

type ProviderConfig struct {
	Name    string   `json:"name"`
	APIKey  string   `json:"-"`
	BaseURL string   `json:"base_url,omitempty"`
	Models  []string `json:"models"`
	Enabled bool     `json:"enabled"`
}

type ProviderStatus struct {
	Name            string   `json:"name"`
	Connected       bool     `json:"connected"`
	AvailableModels []string `json:"available_models"`
	HasAPIKey       bool     `json:"has_api_key"`
	RateLimited     bool     `json:"rate_limited"`
	LastCheck       time.Time `json:"last_check"`
}

type ProviderBridge struct {
	router            *ModelRouter
	budget            *BudgetManager
	mu                sync.RWMutex
	providerStatus    map[string]*ProviderStatus
	modelAvailability map[string]bool
}

func NewProviderBridge(router *ModelRouter, budget *BudgetManager) *ProviderBridge {
	return &ProviderBridge{
		router:            router,
		budget:            budget,
		providerStatus:    make(map[string]*ProviderStatus),
		modelAvailability: make(map[string]bool),
	}
}

func (pb *ProviderBridge) SyncFromConfig(providers []ProviderConfig) {
	pb.mu.Lock()
	defer pb.mu.Unlock()

	pb.modelAvailability = make(map[string]bool)

	for _, pc := range providers {
		if !pc.Enabled {
			continue
		}

		status := &ProviderStatus{
			Name:            pc.Name,
			Connected:       pc.APIKey != "",
			AvailableModels: pc.Models,
			HasAPIKey:       pc.APIKey != "",
			LastCheck:       time.Now(),
		}
		pb.providerStatus[pc.Name] = status

		if !status.HasAPIKey {
			continue
		}

		for _, model := range pc.Models {
			pb.modelAvailability[model] = true

			ep := &ModelEndpoint{
				ID:            fmt.Sprintf("%s-%s", pc.Name, model),
				Provider:      pc.Name,
				Model:         model,
				APIKey:        pc.APIKey,
				BaseURL:       pc.BaseURL,
				MaxConcurrent: 10,
			}
			pb.router.AddEndpoint(ep)
		}
	}
}

func (pb *ProviderBridge) GetAvailableModels() []string {
	pb.mu.RLock()
	defer pb.mu.RUnlock()
	var models []string
	for model, available := range pb.modelAvailability {
		if available {
			for _, ps := range pb.providerStatus {
				if ps.RateLimited {
					continue
				}
				for _, m := range ps.AvailableModels {
					if m == model {
						models = append(models, model)
						break
					}
				}
				break
			}
		}
	}
	if len(models) == 0 {
		for m, a := range pb.modelAvailability {
			if a {
				models = append(models, m)
			}
		}
	}
	return models
}

func (pb *ProviderBridge) GetAvailableModelsByProvider() map[string][]string {
	pb.mu.RLock()
	defer pb.mu.RUnlock()
	result := make(map[string][]string)
	for _, ps := range pb.providerStatus {
		if !ps.HasAPIKey || ps.RateLimited {
			continue
		}
		for _, m := range ps.AvailableModels {
			if pb.modelAvailability[m] {
				result[ps.Name] = append(result[ps.Name], m)
			}
		}
	}
	return result
}

func (pb *ProviderBridge) IsModelAvailable(model string) bool {
	pb.mu.RLock()
	defer pb.mu.RUnlock()
	return pb.modelAvailability[model]
}

func (pb *ProviderBridge) SelectModelWithBudget(engagementID string, workerType WorkerType, requiredCaps []string) (*ModelEndpoint, error) {
	if pb.budget.IsPaused(engagementID) {
		return nil, fmt.Errorf("engagement %s paused due to budget exhaustion", engagementID)
	}

	ep, err := pb.router.Route(workerType, requiredCaps)
	if err != nil {
		return nil, err
	}

	cfg, hasBudget := pb.budget.GetConfig(engagementID)
	if !hasBudget || !cfg.Enabled {
		return ep, nil
	}

	estimatedCost := pb.budget.EstimateCost(ep.Model, 4000, 2000)
	if pb.budget.CanSpend(engagementID, estimatedCost) {
		return ep, nil
	}

	if cfg.OnExhausted == "fallback" {
		fallbackModel := cfg.FallbackToModel
		if fallbackModel == "" {
			var savings float64
			fallbackModel, savings = pb.budget.SuggestCheaperModel(ep.Model, engagementID)
			_ = savings
		}
		if fallbackModel != "" {
			fallbackCost := pb.budget.EstimateCost(fallbackModel, 4000, 2000)
			if pb.budget.CanSpend(engagementID, fallbackCost) {
				fbEp, err := pb.findEndpointByModel(fallbackModel)
				if err == nil {
					return fbEp, nil
				}
			}
		}
	}

	if cfg.OnExhausted == "pause" {
		pb.budget.Pause(engagementID)
		return nil, fmt.Errorf("engagement %s paused: budget exhausted, no affordable fallback available", engagementID)
	}

	return ep, nil
}

func (pb *ProviderBridge) findEndpointByModel(model string) (*ModelEndpoint, error) {
	endpoints := pb.router.Endpoints()
	for _, ep := range endpoints {
		if ep.Model == model && ep.Healthy.Load() {
			return ep, nil
		}
	}
	return nil, fmt.Errorf("no healthy endpoint for model %s", model)
}

func (pb *ProviderBridge) RecordTaskCompletion(engagementID string, modelID string, inputTokens, outputTokens int64, workerType WorkerType, taskID string) {
	usage := TokenUsage{
		ModelID:      modelID,
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		Timestamp:    time.Now(),
		WorkerType:   workerType,
		TaskID:       taskID,
	}

	for _, ps := range pb.providerStatus {
		for _, m := range ps.AvailableModels {
			if m == modelID {
				usage.Provider = ps.Name
				break
			}
		}
		if usage.Provider != "" {
			break
		}
	}

	_ = pb.budget.RecordUsage(usage)
}

func (pb *ProviderBridge) CheckProviderHealth(providerName string) ProviderStatus {
	pb.mu.RLock()
	ps, ok := pb.providerStatus[providerName]
	pb.mu.RUnlock()
	if !ok {
		return ProviderStatus{Name: providerName}
	}

	pb.mu.Lock()
	defer pb.mu.Unlock()
	ps.LastCheck = time.Now()
	ps.Connected = ps.HasAPIKey && !ps.RateLimited
	return *ps
}

func (pb *ProviderBridge) MarkRateLimited(providerName string) {
	pb.mu.Lock()
	defer pb.mu.Unlock()
	if ps, ok := pb.providerStatus[providerName]; ok {
		ps.RateLimited = true
	}
}

func (pb *ProviderBridge) ClearRateLimit(providerName string) {
	pb.mu.Lock()
	defer pb.mu.Unlock()
	if ps, ok := pb.providerStatus[providerName]; ok {
		ps.RateLimited = false
	}
}
