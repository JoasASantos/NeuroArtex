package subscription

import (
	"context"
	"fmt"
	"time"
)

type Provider struct {
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name"`
	Type        ProviderType      `json:"type"`
	MCPConfig   string            `json:"mcp_config"`
	EnvVars     map[string]string `json:"env_vars,omitempty"`
	Binary      string            `json:"binary"`
	Installed   bool              `json:"installed"`
	Version     string            `json:"version,omitempty"`
}

type ProviderType string

const (
	ProviderClaudeCode ProviderType = "claude_code"
	ProviderOpenCode   ProviderType = "opencode"
	ProviderCodex      ProviderType = "codex"
	ProviderGeminiCLI  ProviderType = "gemini_cli"
	ProviderAiderChat  ProviderType = "aider"
	ProviderContinue   ProviderType = "continue"
	ProviderCursor     ProviderType = "cursor"
	ProviderCustom     ProviderType = "custom"
)

type ProviderCapability string

const (
	CapMCP      ProviderCapability = "mcp"
	CapTools    ProviderCapability = "tools"
	CapStreaming ProviderCapability = "streaming"
	CapWorkers  ProviderCapability = "workers"
	CapFiles    ProviderCapability = "files"
	CapShell    ProviderCapability = "shell"
)

type ProviderSpec struct {
	Provider     Provider             `json:"provider"`
	Capabilities []ProviderCapability `json:"capabilities"`
	MCPPath      string               `json:"mcp_config_path"`
	SetupCmds    []string             `json:"setup_commands,omitempty"`
}

func BuiltinProviders() []ProviderSpec {
	return []ProviderSpec{
		{
			Provider: Provider{Name: "claude-code", DisplayName: "Claude Code", Type: ProviderClaudeCode, Binary: "claude", MCPConfig: "mcp/config/claude-code.json"},
			Capabilities: []ProviderCapability{CapMCP, CapTools, CapStreaming, CapWorkers, CapFiles, CapShell},
			MCPPath: "~/.claude/settings.json",
			SetupCmds: []string{"claude mcp add neuroartex -- neuroartex-mcp-server"},
		},
		{
			Provider: Provider{Name: "opencode", DisplayName: "OpenCode", Type: ProviderOpenCode, Binary: "opencode", MCPConfig: "mcp/config/opencode.json"},
			Capabilities: []ProviderCapability{CapMCP, CapTools, CapStreaming, CapFiles, CapShell},
			MCPPath: "~/.opencode/config.json",
		},
		{
			Provider: Provider{Name: "codex", DisplayName: "OpenAI Codex CLI", Type: ProviderCodex, Binary: "codex", MCPConfig: "mcp/config/opencode.json"},
			Capabilities: []ProviderCapability{CapTools, CapFiles, CapShell},
		},
		{
			Provider: Provider{Name: "gemini-cli", DisplayName: "Gemini CLI", Type: ProviderGeminiCLI, Binary: "gemini", MCPConfig: "mcp/config/opencode.json"},
			Capabilities: []ProviderCapability{CapMCP, CapTools, CapStreaming, CapFiles, CapShell},
		},
		{
			Provider: Provider{Name: "aider", DisplayName: "Aider Chat", Type: ProviderAiderChat, Binary: "aider"},
			Capabilities: []ProviderCapability{CapTools, CapFiles, CapShell},
		},
		{
			Provider: Provider{Name: "cursor", DisplayName: "Cursor IDE", Type: ProviderCursor, Binary: "cursor", MCPConfig: "mcp/config/cursor.json"},
			Capabilities: []ProviderCapability{CapMCP, CapTools, CapStreaming, CapFiles},
			MCPPath: "~/.cursor/mcp.json",
		},
	}
}

type ProviderInterface interface {
	Name() string
	Connect(ctx context.Context) error
	Disconnect() error
	IsConnected() bool
	SendPrompt(ctx context.Context, prompt string) (string, error)
	Capabilities() []ProviderCapability
}

type MCPProviderAdapter struct {
	spec      ProviderSpec
	connected bool
	sessionID string
}

func NewMCPProviderAdapter(spec ProviderSpec) *MCPProviderAdapter {
	return &MCPProviderAdapter{spec: spec}
}

func (p *MCPProviderAdapter) Name() string { return p.spec.Provider.Name }
func (p *MCPProviderAdapter) Connect(ctx context.Context) error {
	p.connected = true
	p.sessionID = fmt.Sprintf("session-%s-%d", p.spec.Provider.Name, time.Now().Unix())
	return nil
}
func (p *MCPProviderAdapter) Disconnect() error { p.connected = false; p.sessionID = ""; return nil }
func (p *MCPProviderAdapter) IsConnected() bool { return p.connected }
func (p *MCPProviderAdapter) SendPrompt(ctx context.Context, prompt string) (string, error) {
	if !p.connected { return "", fmt.Errorf("provider %s is not connected", p.spec.Provider.Name) }
	return "", fmt.Errorf("direct prompt sending requires provider-specific implementation")
}
func (p *MCPProviderAdapter) Capabilities() []ProviderCapability { return p.spec.Capabilities }
