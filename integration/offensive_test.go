package integration

import (
	"log/slog"
	"os"
	"testing"

	"github.com/BaaRai/NeuroArtex/memory"
	"github.com/BaaRai/NeuroArtex/planner"
	"github.com/BaaRai/NeuroArtex/workers"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestRegistryInit(t *testing.T) {
	cfg := DefaultConfig()
	reg := NewRegistry(cfg, testLogger())

	if reg == nil {
		t.Fatal("NewRegistry returned nil")
	}
	if !reg.IsAvailable(CapOOB) {
		t.Error("OOB should be enabled by default")
	}
	if reg.IsAvailable(CapPayloadFactory) {
		t.Error("PayloadFactory should be disabled by default")
	}
}

func TestRegistryUpdateConfig(t *testing.T) {
	cfg := DefaultConfig()
	reg := NewRegistry(cfg, testLogger())

	cfg.EnablePayloadFactory = true
	cfg.EnableEDREvasion = true
	reg.UpdateConfig(cfg)

	if !reg.IsAvailable(CapPayloadFactory) {
		t.Error("PayloadFactory should be enabled after config update")
	}
	if !reg.IsAvailable(CapEDREvasion) {
		t.Error("EDREvasion should be enabled after config update")
	}
}

func TestCapabilityEnableDisable(t *testing.T) {
	cfg := CapabilityConfig{}
	for _, cap := range AllCapabilities {
		if cfg.IsEnabled(cap) {
			t.Errorf("%s should be disabled in zero-value config", cap)
		}
	}

	full := CapabilityConfig{
		EnablePayloadFactory:   true,
		EnableEDREvasion:       true,
		EnableADPath:           true,
		EnableCredentialIntel:  true,
		EnableAPIFuzzer:        true,
		EnableTrafficMod:       true,
		EnableAutoPivot:        true,
		EnableLOLBins:          true,
		EnableContainerExploit: true,
		EnableCloudPrivesc:     true,
		EnableOOB:              true,
		EnableBurpBridge:       true,
	}
	for _, cap := range AllCapabilities {
		if !full.IsEnabled(cap) {
			t.Errorf("%s should be enabled in full config", cap)
		}
	}
}

func TestPhaseHookMapping(t *testing.T) {
	cfg := CapabilityConfig{
		EnablePayloadFactory:   true,
		EnableEDREvasion:       true,
		EnableADPath:           true,
		EnableCredentialIntel:  true,
		EnableAPIFuzzer:        true,
		EnableTrafficMod:       true,
		EnableAutoPivot:        true,
		EnableLOLBins:          true,
		EnableContainerExploit: true,
		EnableCloudPrivesc:     true,
		EnableOOB:              true,
		EnableBurpBridge:       true,
	}
	reg := NewRegistry(cfg, testLogger())

	tests := []struct {
		phase    planner.Phase
		minCaps  int
	}{
		{planner.PhaseReconnaissance, 4},
		{planner.PhaseWeaponization, 1},
		{planner.PhaseDelivery, 1},
		{planner.PhaseExploitation, 5},
		{planner.PhaseInstallation, 2},
		{planner.PhaseC2, 0},
		{planner.PhaseActions, 5},
	}

	for _, tt := range tests {
		caps := reg.ForPhase(tt.phase)
		if len(caps) < tt.minCaps {
			t.Errorf("phase %s: expected at least %d capabilities, got %d", tt.phase, tt.minCaps, len(caps))
		}
	}
}

func TestForWorkerType(t *testing.T) {
	cfg := CapabilityConfig{
		EnablePayloadFactory: true,
		EnableEDREvasion:     true,
		EnableADPath:         true,
		EnableAPIFuzzer:      true,
	}
	reg := NewRegistry(cfg, testLogger())

	exploitCaps := reg.ForWorkerType(workers.WorkerExploit)
	if len(exploitCaps) < 3 {
		t.Errorf("exploit worker should have at least 3 caps, got %d", len(exploitCaps))
	}

	reconCaps := reg.ForWorkerType(workers.WorkerRecon)
	if len(reconCaps) < 2 {
		t.Errorf("recon worker should have at least 2 caps, got %d", len(reconCaps))
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.AutoSelectCapability {
		t.Error("AutoSelectCapability should be true by default")
	}
	if cfg.MaxEvasionScore != 0 {
		t.Error("MaxEvasionScore should be 0 by default")
	}
}

func TestNewOffensiveCapabilities(t *testing.T) {
	store := memory.NewInMemoryStore()
	logger := testLogger()
	mem := memory.NewMemoryManager(store, logger)

	oc := NewOffensiveCapabilities(DefaultConfig(), mem, logger)
	if oc == nil {
		t.Fatal("NewOffensiveCapabilities returned nil")
	}
	if oc.Payload == nil {
		t.Error("Payload engine should be initialized")
	}
	if oc.EDR == nil {
		t.Error("EDR engine should be initialized")
	}
	if oc.ADPath == nil {
		t.Error("ADPath engine should be initialized")
	}
	if oc.CredInt == nil {
		t.Error("CredInt engine should be initialized")
	}
	if oc.Registry == nil {
		t.Error("Registry should be initialized")
	}
}

func TestExecuteDisabledCapability(t *testing.T) {
	store := memory.NewInMemoryStore()
	logger := testLogger()
	mem := memory.NewMemoryManager(store, logger)
	oc := NewOffensiveCapabilities(DefaultConfig(), mem, logger)

	_, err := oc.ExecuteCapability(CapPayloadFactory, TaskContext{})
	if err == nil {
		t.Error("executing disabled capability should return error")
	}
}

func TestSuggestCapabilities(t *testing.T) {
	store := memory.NewInMemoryStore()
	logger := testLogger()
	mem := memory.NewMemoryManager(store, logger)

	cfg := CapabilityConfig{
		EnableAPIFuzzer: true,
		EnableOOB:       true,
	}
	oc := NewOffensiveCapabilities(cfg, mem, logger)

	ctx := TaskContext{
		WorkerType: workers.WorkerWebExploit,
		Phase:      planner.PhaseExploitation,
	}

	suggestions := oc.SuggestCapabilities(ctx)
	if len(suggestions) == 0 {
		t.Error("should have suggestions for web exploit worker in exploitation phase")
	}
}

func TestOnPhaseHooks(t *testing.T) {
	store := memory.NewInMemoryStore()
	logger := testLogger()
	mem := memory.NewMemoryManager(store, logger)

	cfg := CapabilityConfig{
		EnablePayloadFactory: true,
		EnableEDREvasion:     true,
		EnableLOLBins:        true,
	}
	oc := NewOffensiveCapabilities(cfg, mem, logger)

	ctx := TaskContext{EngagementID: "test-eng", TargetHost: "10.0.0.1"}

	result := oc.OnPhase(planner.PhaseWeaponization, ctx)
	if result == nil {
		t.Fatal("OnPhase returned nil")
	}
	if len(result.Suggestions) == 0 {
		t.Error("weaponization phase should have suggestions with payload+edr+lolbins enabled")
	}
}

func TestTaskEnhancer(t *testing.T) {
	store := memory.NewInMemoryStore()
	logger := testLogger()
	mem := memory.NewMemoryManager(store, logger)

	cfg := CapabilityConfig{
		EnableAutoPivot:        true,
		EnableContainerExploit: true,
		EnableCredentialIntel:  true,
	}
	oc := NewOffensiveCapabilities(cfg, mem, logger)
	te := NewTaskEnhancer(oc)

	if te == nil {
		t.Fatal("NewTaskEnhancer returned nil")
	}

	ctx := TaskContext{EngagementID: "test", TargetHost: "10.0.0.5"}
	suggestions := te.AfterInitialAccess(ctx)
	if len(suggestions) < 2 {
		t.Errorf("expected at least 2 suggestions after initial access, got %d", len(suggestions))
	}
}

func TestValidatePreExecutionNoEDR(t *testing.T) {
	store := memory.NewInMemoryStore()
	logger := testLogger()
	mem := memory.NewMemoryManager(store, logger)
	oc := NewOffensiveCapabilities(DefaultConfig(), mem, logger)

	action := Action{
		Name:       "test_exploit",
		WorkerType: workers.WorkerExploit,
		TargetHost: "10.0.0.1",
		Technique:  "process_injection",
	}

	result, err := oc.ValidatePreExecution(action)
	if err != nil {
		t.Fatalf("ValidatePreExecution failed: %v", err)
	}
	if !result.Approved {
		t.Error("action should be approved when EDR evasion is disabled")
	}
}

func TestEnabledCapabilities(t *testing.T) {
	cfg := CapabilityConfig{
		EnablePayloadFactory: true,
		EnableOOB:            true,
	}
	reg := NewRegistry(cfg, testLogger())

	enabled := reg.Enabled()
	if len(enabled) != 2 {
		t.Errorf("expected 2 enabled capabilities, got %d", len(enabled))
	}
}

func TestCapabilityMetaCompleteness(t *testing.T) {
	for _, name := range AllCapabilities {
		meta, ok := capabilityMeta[name]
		if !ok {
			t.Errorf("capability %s missing from capabilityMeta", name)
			continue
		}
		if meta.Description == "" {
			t.Errorf("capability %s has empty description", name)
		}
		if len(meta.Phases) == 0 {
			t.Errorf("capability %s has no phases", name)
		}
		if len(meta.WorkerTypes) == 0 {
			t.Errorf("capability %s has no worker types", name)
		}
	}
}
