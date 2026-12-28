package subscription

import (
	"fmt"
	"os/exec"
	"sync"
)

type Registry struct {
	mu        sync.RWMutex
	providers map[string]ProviderSpec
	active    map[string]ProviderInterface
}

func NewRegistry() *Registry {
	r := &Registry{providers: make(map[string]ProviderSpec), active: make(map[string]ProviderInterface)}
	for _, spec := range BuiltinProviders() { r.providers[spec.Provider.Name] = spec }
	return r
}

func (r *Registry) Register(spec ProviderSpec) {
	r.mu.Lock(); defer r.mu.Unlock()
	r.providers[spec.Provider.Name] = spec
}

func (r *Registry) Get(name string) (ProviderSpec, bool) {
	r.mu.RLock(); defer r.mu.RUnlock()
	spec, ok := r.providers[name]; return spec, ok
}

func (r *Registry) List() []ProviderSpec {
	r.mu.RLock(); defer r.mu.RUnlock()
	out := make([]ProviderSpec, 0, len(r.providers))
	for _, spec := range r.providers { out = append(out, spec) }
	return out
}

func (r *Registry) Detect() []ProviderSpec {
	r.mu.Lock(); defer r.mu.Unlock()
	var found []ProviderSpec
	for name, spec := range r.providers {
		if spec.Provider.Binary != "" {
			path, err := exec.LookPath(spec.Provider.Binary)
			if err == nil && path != "" {
				spec.Provider.Installed = true
				out, verr := exec.Command(spec.Provider.Binary, "--version").Output()
				if verr == nil { spec.Provider.Version = string(out) }
			} else { spec.Provider.Installed = false }
		}
		r.providers[name] = spec
		found = append(found, spec)
	}
	return found
}

func (r *Registry) Activate(name string) (ProviderInterface, error) {
	r.mu.Lock(); defer r.mu.Unlock()
	spec, ok := r.providers[name]
	if !ok { return nil, fmt.Errorf("provider %q not registered", name) }
	if iface, exists := r.active[name]; exists { return iface, nil }
	adapter := NewMCPProviderAdapter(spec)
	r.active[name] = adapter
	return adapter, nil
}

func (r *Registry) Deactivate(name string) error {
	r.mu.Lock(); defer r.mu.Unlock()
	iface, ok := r.active[name]
	if !ok { return nil }
	if err := iface.Disconnect(); err != nil { return err }
	delete(r.active, name); return nil
}

func (r *Registry) Active() map[string]ProviderInterface {
	r.mu.RLock(); defer r.mu.RUnlock()
	out := make(map[string]ProviderInterface, len(r.active))
	for k, v := range r.active { out[k] = v }
	return out
}

func (r *Registry) Remove(name string) {
	r.mu.Lock(); defer r.mu.Unlock()
	if iface, ok := r.active[name]; ok { _ = iface.Disconnect(); delete(r.active, name) }
	delete(r.providers, name)
}
