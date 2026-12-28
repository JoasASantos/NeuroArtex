package gates

var DefaultGatePresets = map[string][]GateConfig{
	"strict": {
		{Type: GateFalsePositive, Enabled: true, AutoApprove: false, RequireVotes: 3, TimeoutSeconds: 300},
		{Type: GateExploitVerify, Enabled: true, AutoApprove: false, RequireVotes: 2, TimeoutSeconds: 600},
		{Type: GatePathDiscovery, Enabled: true, AutoApprove: false, RequireVotes: 2, TimeoutSeconds: 300},
		{Type: GateSeverityConfirm, Enabled: true, AutoApprove: false, RequireVotes: 2, TimeoutSeconds: 300},
		{Type: GateScopeCheck, Enabled: true, AutoApprove: false, RequireVotes: 1, TimeoutSeconds: 120},
		{Type: GateComplianceCheck, Enabled: true, AutoApprove: false, RequireVotes: 1, TimeoutSeconds: 120},
	},
	"balanced": {
		{Type: GateFalsePositive, Enabled: true, AutoApprove: false, RequireVotes: 2, TimeoutSeconds: 300},
		{Type: GateExploitVerify, Enabled: true, AutoApprove: false, RequireVotes: 1, TimeoutSeconds: 600},
		{Type: GatePathDiscovery, Enabled: true, AutoApprove: true, RequireVotes: 1, TimeoutSeconds: 300},
		{Type: GateSeverityConfirm, Enabled: true, AutoApprove: true, RequireVotes: 1, TimeoutSeconds: 300},
		{Type: GateScopeCheck, Enabled: true, AutoApprove: false, RequireVotes: 1, TimeoutSeconds: 120},
		{Type: GateComplianceCheck, Enabled: true, AutoApprove: false, RequireVotes: 1, TimeoutSeconds: 120},
	},
	"fast": {
		{Type: GateFalsePositive, Enabled: true, AutoApprove: true, RequireVotes: 1, TimeoutSeconds: 120},
		{Type: GateExploitVerify, Enabled: true, AutoApprove: true, RequireVotes: 1, TimeoutSeconds: 300},
		{Type: GatePathDiscovery, Enabled: false},
		{Type: GateSeverityConfirm, Enabled: false},
		{Type: GateScopeCheck, Enabled: true, AutoApprove: true, RequireVotes: 1, TimeoutSeconds: 60},
		{Type: GateComplianceCheck, Enabled: false},
	},
	"off": {
		{Type: GateFalsePositive, Enabled: false},
		{Type: GateExploitVerify, Enabled: false},
		{Type: GatePathDiscovery, Enabled: false},
		{Type: GateSeverityConfirm, Enabled: false},
		{Type: GateScopeCheck, Enabled: false},
		{Type: GateComplianceCheck, Enabled: false},
	},
}

func PresetNames() []string {
	return []string{"strict", "balanced", "fast", "off"}
}

func GetPreset(name string) []GateConfig {
	if configs, ok := DefaultGatePresets[name]; ok {
		out := make([]GateConfig, len(configs))
		copy(out, configs)
		return out
	}
	return nil
}
