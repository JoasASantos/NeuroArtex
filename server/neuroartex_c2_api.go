package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// c2ConfigEntry represents one C2 framework in c2-config.json.
type c2ConfigEntry struct {
	Name      string `json:"name"`
	Framework string `json:"framework"`
	URL       string `json:"url"`
	Token     string `json:"token,omitempty"`
	Enabled   bool   `json:"enabled"`
}

// c2ConfigFile represents the full c2-config.json structure.
type c2ConfigFile struct {
	Default  string          `json:"default"`
	Adapters []c2ConfigEntry `json:"adapters"`
}

func (s *Server) c2ConfigPath() string {
	return filepath.Join(s.m.dir, "c2", "c2-config.json")
}

func (s *Server) loadC2Config() (*c2ConfigFile, error) {
	data, err := os.ReadFile(s.c2ConfigPath())
	if err != nil {
		if os.IsNotExist(err) {
			return &c2ConfigFile{Adapters: []c2ConfigEntry{}}, nil
		}
		return nil, err
	}
	var cfg c2ConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (s *Server) saveC2Config(cfg *c2ConfigFile) error {
	dir := filepath.Dir(s.c2ConfigPath())
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.c2ConfigPath(), data, 0600)
}

// nxListC2 returns the C2 configuration (tokens masked).
func (s *Server) nxListC2(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadC2Config()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	masked := make([]map[string]any, len(cfg.Adapters))
	for i, a := range cfg.Adapters {
		tok := ""
		if a.Token != "" {
			tok = a.Token[:min(4, len(a.Token))] + "****"
		}
		masked[i] = map[string]any{
			"name":      a.Name,
			"framework": a.Framework,
			"url":       a.URL,
			"token":     tok,
			"enabled":   a.Enabled,
		}
	}
	writeJSON(w, 200, map[string]any{"default": cfg.Default, "adapters": masked})
}

// nxSaveC2 adds or updates a C2 adapter in the config.
func (s *Server) nxSaveC2(w http.ResponseWriter, r *http.Request) {
	var entry c2ConfigEntry
	if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
		writeJSON(w, 400, map[string]any{"error": "invalid JSON"})
		return
	}
	if entry.Name == "" || entry.Framework == "" || entry.URL == "" {
		writeJSON(w, 400, map[string]any{"error": "name, framework, and url are required"})
		return
	}
	cfg, err := s.loadC2Config()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	found := false
	for i, a := range cfg.Adapters {
		if a.Name == entry.Name {
			cfg.Adapters[i] = entry
			found = true
			break
		}
	}
	if !found {
		cfg.Adapters = append(cfg.Adapters, entry)
	}
	if cfg.Default == "" {
		cfg.Default = entry.Name
	}
	if err := s.saveC2Config(cfg); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// nxDeleteC2 removes a C2 adapter from the config.
func (s *Server) nxDeleteC2(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cfg, err := s.loadC2Config()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	newAdapters := make([]c2ConfigEntry, 0, len(cfg.Adapters))
	for _, a := range cfg.Adapters {
		if a.Name != name {
			newAdapters = append(newAdapters, a)
		}
	}
	cfg.Adapters = newAdapters
	if cfg.Default == name && len(cfg.Adapters) > 0 {
		cfg.Default = cfg.Adapters[0].Name
	}
	if err := s.saveC2Config(cfg); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// nxTestC2 tests connectivity to a C2 adapter by calling its status() method.
func (s *Server) nxTestC2(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	script := fmt.Sprintf(`
import sys, json, os
sys.path.insert(0, %q)
os.chdir(%q)
from c2.c2_adapter import load_adapters
try:
    adapters, _ = load_adapters(%q)
except Exception as e:
    print(json.dumps({"ok": False, "error": str(e)}))
    sys.exit(0)
if %q not in adapters:
    print(json.dumps({"ok": False, "error": "adapter not found"}))
    sys.exit(0)
try:
    result = adapters[%q].status()
    print(json.dumps({"ok": True, "status": result}))
except Exception as e:
    print(json.dumps({"ok": False, "error": str(e)}))
`, s.m.dir, s.m.dir, s.c2ConfigPath(), name, name)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-c", script)
	cmd.Dir = s.m.dir
	out, err := cmd.Output()
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var result map[string]any
	if err := json.Unmarshal(out, &result); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "invalid output"})
		return
	}
	writeJSON(w, 200, result)
}

// nxC2Sessions lists active sessions/beacons from a C2 adapter.
func (s *Server) nxC2Sessions(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	script := fmt.Sprintf(`
import sys, json, os
sys.path.insert(0, %q)
os.chdir(%q)
from c2.c2_adapter import load_adapters
try:
    adapters, _ = load_adapters(%q)
except Exception as e:
    print(json.dumps({"ok": False, "error": str(e)}))
    sys.exit(0)
if %q not in adapters:
    print(json.dumps({"ok": False, "error": "adapter not found"}))
    sys.exit(0)
try:
    sessions = adapters[%q].sessions()
    print(json.dumps({"ok": True, "sessions": sessions}))
except Exception as e:
    print(json.dumps({"ok": False, "error": str(e)}))
`, s.m.dir, s.m.dir, s.c2ConfigPath(), name, name)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-c", script)
	cmd.Dir = s.m.dir
	out, err := cmd.Output()
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var result map[string]any
	if err := json.Unmarshal(out, &result); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "invalid output"})
		return
	}
	writeJSON(w, 200, result)
}

// nxNeuroArtexSettings returns NeuroArtex-specific settings.
func (s *Server) nxNeuroArtexSettings(w http.ResponseWriter, r *http.Request) {
	autoVote, _, _ := s.m.pg.GetSetting("neuroartex_auto_vote")
	c2Cfg, _ := s.loadC2Config()
	c2Count := 0
	if c2Cfg != nil {
		c2Count = len(c2Cfg.Adapters)
	}

	writeJSON(w, 200, map[string]any{
		"auto_vote":  autoVote == "true",
		"c2_count":   c2Count,
		"c2_default": c2Cfg.Default,
		"shield":     true,
		"stealth":    true,
		"edr_check":  true,
	})
}
