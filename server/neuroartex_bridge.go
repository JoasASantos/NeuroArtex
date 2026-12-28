package server

import (
	"sync"

	"github.com/BaaRai/NeuroArtex/credint"
	"github.com/BaaRai/NeuroArtex/evasion"
	"github.com/BaaRai/NeuroArtex/integration"
	"github.com/BaaRai/NeuroArtex/lolbins"
	"github.com/BaaRai/NeuroArtex/payload"
	"github.com/BaaRai/NeuroArtex/shield"
	"github.com/BaaRai/NeuroArtex/stealth"

	actool "github.com/Autumn-27/norma/tool"
)

// neuroArtexBridge holds the lazy-initialized ToolsBridge that provides extra
// tools for ARTEX workers. It is created on first use so it adds zero cost
// when NeuroArtex capabilities are not enabled.
type neuroArtexBridge struct {
	once   sync.Once
	bridge *integration.ToolsBridge
}

func (n *neuroArtexBridge) init(skillDir string) {
	n.once.Do(func() {
		oc := &integration.OffensiveCapabilities{
			Payload: payload.NewPayloadFactory(),
			EDR:     evasion.NewEDREngine(),
			LOLBins: lolbins.NewCatalog(),
			CredInt: credint.New(),
		}
		ec := integration.NewEnhancedCapabilities(
			shield.ShieldConfig{Enabled: true, ScanEncoded: true},
			stealth.StealthConfig{Enabled: true, ProxyRotation: true, TLSImpersonation: true, BrowserEmulation: true},
		)
		ec.SkillsDir = skillDir
		n.bridge = integration.NewToolsBridge(oc, ec, skillDir)
		n.bridge.EnableAll()
	})
}

// neuroArtexExtraTools returns the extra tools to inject into the ARTEX worker.
// Returns nil when capabilities are not available (safe to pass to variadic).
func (s *Server) neuroArtexExtraTools() []actool.CoreTool {
	if s.nxBridge == nil {
		return nil
	}
	s.nxBridge.init(s.skillDir)
	return s.nxBridge.bridge.ExtraTools()
}
