package workers

import (
	"encoding/json"
	"fmt"
	"os"
)

// ModelEndpointConfig is the JSON-friendly configuration for an endpoint.
type ModelEndpointConfig struct {
	ID            string   `json:"id"`
	Provider      string   `json:"provider"`
	Model         string   `json:"model"`
	BaseURL       string   `json:"base_url,omitempty"`
	MaxConcurrent int      `json:"max_concurrent,omitempty"`
	Capabilities  []string `json:"capabilities,omitempty"`
	Enabled       bool     `json:"enabled"`
}

// RoutingRuleConfig is the JSON-friendly routing rule.
type RoutingRuleConfig struct {
	WorkerType           string   `json:"worker_type"`
	Strategy             string   `json:"strategy"`
	PreferredProviders   []string `json:"preferred_providers,omitempty"`
	RequiredCapabilities []string `json:"required_capabilities,omitempty"`
	MaxCostPerToken      float64  `json:"max_cost_per_token,omitempty"`
	MaxLatencyMs         int64    `json:"max_latency_ms,omitempty"`
}

// FallbackStepConfig is the JSON-friendly fallback step.
type FallbackStepConfig struct {
	EndpointID    string   `json:"endpoint_id"`
	TimeoutMs     int64    `json:"timeout_ms,omitempty"`
	RetryOnErrors []string `json:"retry_on_errors,omitempty"`
}

// FallbackChainConfig is the JSON-friendly fallback chain.
type FallbackChainConfig struct {
	Steps        []FallbackStepConfig `json:"steps"`
	MaxRetries   int                  `json:"max_retries"`
	RetryDelayMs int                  `json:"retry_delay_ms"`
}

// MultiModelConfig is the top-level configuration for multi-model routing.
type MultiModelConfig struct {
	Endpoints      []ModelEndpointConfig          `json:"endpoints"`
	RoutingRules   []RoutingRuleConfig            `json:"routing_rules,omitempty"`
	FallbackChains map[string]FallbackChainConfig  `json:"fallback_chains,omitempty"`
	DefaultStrategy string                        `json:"default_strategy,omitempty"`
}

// LoadMultiModelConfig reads configuration from a JSON file.
func LoadMultiModelConfig(path string) (*MultiModelConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load multimodel config: %w", err)
	}
	var cfg MultiModelConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse multimodel config: %w", err)
	}
	return &cfg, nil
}

// DefaultMultiModelConfig returns a configuration with Anthropic models pre-configured.
func DefaultMultiModelConfig() *MultiModelConfig {
	return &MultiModelConfig{
		DefaultStrategy: "least_loaded",
		Endpoints: []ModelEndpointConfig{
			{
				ID: "anthropic-opus", Provider: "anthropic", Model: "claude-opus-5-6",
				MaxConcurrent: 5, Enabled: true,
				Capabilities: []string{"code", "reasoning", "vision", "long_context", "tool_use"},
			},
			{
				ID: "anthropic-sonnet", Provider: "anthropic", Model: "claude-sonnet-5-6",
				MaxConcurrent: 10, Enabled: true,
				Capabilities: []string{"code", "reasoning", "vision", "long_context", "tool_use"},
			},
			{
				ID: "anthropic-haiku", Provider: "anthropic", Model: "claude-haiku-5-5",
				MaxConcurrent: 20, Enabled: true,
				Capabilities: []string{"code", "reasoning", "tool_use"},
			},
			{
				ID: "anthropic-fable", Provider: "anthropic", Model: "claude-fable-5-2",
				MaxConcurrent: 5, Enabled: true,
				Capabilities: []string{"code", "reasoning", "vision", "long_context", "tool_use"},
			},
			{
				ID: "openai-gpt4", Provider: "openai", Model: "gpt-4.1",
				MaxConcurrent: 10, Enabled: false,
				Capabilities: []string{"code", "reasoning", "vision", "tool_use"},
			},
			{
				ID: "openai-gpt4o", Provider: "openai", Model: "gpt-4o",
				MaxConcurrent: 15, Enabled: false,
				Capabilities: []string{"code", "reasoning", "vision", "tool_use"},
			},
			{
				ID: "google-gemini-pro", Provider: "google", Model: "gemini-2.5-pro",
				MaxConcurrent: 10, Enabled: false,
				Capabilities: []string{"code", "reasoning", "vision", "long_context"},
			},
			{
				ID: "google-gemini-flash", Provider: "google", Model: "gemini-2.5-flash",
				MaxConcurrent: 20, Enabled: false,
				Capabilities: []string{"code", "reasoning", "vision"},
			},
			{
				ID: "deepseek-chat", Provider: "deepseek", Model: "deepseek-chat",
				MaxConcurrent: 10, Enabled: false,
				Capabilities: []string{"code", "reasoning", "long_context"},
			},
			{
				ID: "deepseek-reasoner", Provider: "deepseek", Model: "deepseek-reasoner",
				MaxConcurrent: 5, Enabled: false,
				Capabilities: []string{"code", "reasoning", "long_context"},
			},
			{
				ID: "groq-llama", Provider: "groq", Model: "llama-3.3-70b-versatile",
				MaxConcurrent: 20, Enabled: false,
				Capabilities: []string{"code", "reasoning"},
			},
			{
				ID: "ollama-local", Provider: "ollama", Model: "llama3.1",
				BaseURL: "http://localhost:11434", MaxConcurrent: 2, Enabled: false,
				Capabilities: []string{"code", "reasoning"},
			},
			{
				ID: "vllm-local", Provider: "vllm", Model: "custom",
				BaseURL: "http://localhost:8000", MaxConcurrent: 4, Enabled: false,
				Capabilities: []string{"code", "reasoning"},
			},
			{
				ID: "together-mixtral", Provider: "together", Model: "mistralai/Mixtral-8x22B-Instruct-v0.1",
				MaxConcurrent: 10, Enabled: false,
				Capabilities: []string{"code", "reasoning"},
			},
		},
		RoutingRules: []RoutingRuleConfig{
			{WorkerType: "exploit", Strategy: "capability_matched", PreferredProviders: []string{"anthropic"}, RequiredCapabilities: []string{"reasoning", "code"}},
			{WorkerType: "code_audit", Strategy: "capability_matched", PreferredProviders: []string{"anthropic"}, RequiredCapabilities: []string{"reasoning", "code", "long_context"}},
			{WorkerType: "binary_re", Strategy: "capability_matched", PreferredProviders: []string{"anthropic"}, RequiredCapabilities: []string{"reasoning", "code"}},
			{WorkerType: "recon", Strategy: "cost_optimized"},
			{WorkerType: "osint", Strategy: "cost_optimized"},
			{WorkerType: "report", Strategy: "latency_optimized", RequiredCapabilities: []string{"long_context"}},
			{WorkerType: "general", Strategy: "least_loaded"},
		},
	}
}

// ApplyConfig wires a MultiModelConfig into a router and fallback executor.
func ApplyConfig(cfg *MultiModelConfig, router *ModelRouter, fallback *FallbackExecutor) error {
	for _, epc := range cfg.Endpoints {
		if !epc.Enabled {
			continue
		}
		ep := &ModelEndpoint{
			ID:            epc.ID,
			Provider:      epc.Provider,
			Model:         epc.Model,
			BaseURL:       epc.BaseURL,
			MaxConcurrent: epc.MaxConcurrent,
			Capabilities:  epc.Capabilities,
		}
		router.AddEndpoint(ep)
	}

	for _, rc := range cfg.RoutingRules {
		rule := &RoutingRule{
			WorkerType:           WorkerType(rc.WorkerType),
			Strategy:             RouterStrategy(rc.Strategy),
			PreferredProviders:   rc.PreferredProviders,
			RequiredCapabilities: rc.RequiredCapabilities,
			MaxCostPerToken:      rc.MaxCostPerToken,
			MaxLatencyMs:         rc.MaxLatencyMs,
		}
		router.AddRule(rule)
	}

	for wtStr, fcc := range cfg.FallbackChains {
		steps := make([]FallbackStep, len(fcc.Steps))
		for i, s := range fcc.Steps {
			steps[i] = FallbackStep{
				EndpointID:    s.EndpointID,
				TimeoutMs:     s.TimeoutMs,
				RetryOnErrors: s.RetryOnErrors,
			}
		}
		chain := &FallbackChain{
			Steps:        steps,
			MaxRetries:   fcc.MaxRetries,
			RetryDelayMs: fcc.RetryDelayMs,
		}
		fallback.SetChain(WorkerType(wtStr), chain)
	}

	return nil
}

// SaveMultiModelConfig writes configuration to a JSON file.
func SaveMultiModelConfig(path string, cfg *MultiModelConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal multimodel config: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}
