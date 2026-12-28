package stealth

import (
	"testing"
	"time"
)

func TestNewStealthEngine(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})
	if se == nil {
		t.Fatal("NewStealthEngine returned nil")
	}
	if !se.Config.Enabled {
		t.Error("expected Enabled to be true")
	}
	if se.Config.MaxRetries != 3 {
		t.Errorf("expected default MaxRetries=3, got %d", se.Config.MaxRetries)
	}
	if se.Config.RotationInterval != 30*time.Second {
		t.Errorf("expected default RotationInterval=30s, got %v", se.Config.RotationInterval)
	}
	if len(se.Fingerprints.Profiles) != 5 {
		t.Errorf("expected 5 built-in profiles, got %d", len(se.Fingerprints.Profiles))
	}
}

func TestProxyPool(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true, ProxyRotation: true})

	if err := se.AddProxy(ProxyEntry{Host: "", Port: 8080}); err == nil {
		t.Error("expected error for empty host")
	}
	if err := se.AddProxy(ProxyEntry{Host: "proxy1", Port: 0}); err == nil {
		t.Error("expected error for invalid port")
	}

	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "proxy1.example.com", Port: 8080, Country: "US", Latency: 50 * time.Millisecond})
	_ = se.AddProxy(ProxyEntry{Protocol: "socks5", Host: "proxy2.example.com", Port: 1080, Country: "DE", Latency: 100 * time.Millisecond})
	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "proxy3.example.com", Port: 3128, Country: "JP", Latency: 200 * time.Millisecond})

	if len(se.ProxyPool.Proxies) != 3 {
		t.Fatalf("expected 3 proxies, got %d", len(se.ProxyPool.Proxies))
	}

	p1, err := se.GetProxy()
	if err != nil {
		t.Fatalf("GetProxy failed: %v", err)
	}
	if p1.Host != "proxy1.example.com" {
		t.Errorf("expected first proxy, got %s", p1.Host)
	}

	p2, _ := se.GetProxy()
	if p2.Host != "proxy2.example.com" {
		t.Errorf("expected second proxy on round robin, got %s", p2.Host)
	}

	p3, _ := se.GetProxy()
	if p3.Host != "proxy3.example.com" {
		t.Errorf("expected third proxy, got %s", p3.Host)
	}

	p4, _ := se.GetProxy()
	if p4.Host != "proxy1.example.com" {
		t.Errorf("expected wrap around to first proxy, got %s", p4.Host)
	}
}

func TestProxyPoolRandom(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})
	se.ProxyPool.Strategy = Random
	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "proxy1.example.com", Port: 8080})
	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "proxy2.example.com", Port: 8080})

	_, err := se.GetProxy()
	if err != nil {
		t.Fatalf("GetProxy with Random strategy failed: %v", err)
	}
}

func TestProxyPoolLeastLatency(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})
	se.ProxyPool.Strategy = LeastLatency
	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "slow.example.com", Port: 8080, Latency: 500 * time.Millisecond})
	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "fast.example.com", Port: 8080, Latency: 10 * time.Millisecond})

	p, err := se.GetProxy()
	if err != nil {
		t.Fatalf("GetProxy failed: %v", err)
	}
	if p.Host != "fast.example.com" {
		t.Errorf("expected least latency proxy, got %s", p.Host)
	}
}

func TestRemoveDeadProxies(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})
	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "alive.example.com", Port: 8080})
	_ = se.AddProxy(ProxyEntry{Protocol: "http", Host: "dead.example.com", Port: 8080})

	se.ProxyPool.Proxies[1].Alive = false

	removed := se.RemoveDeadProxies()
	if removed != 1 {
		t.Errorf("expected 1 removed, got %d", removed)
	}
	if len(se.ProxyPool.Proxies) != 1 {
		t.Errorf("expected 1 proxy remaining, got %d", len(se.ProxyPool.Proxies))
	}
	if se.ProxyPool.Proxies[0].Host != "alive.example.com" {
		t.Errorf("expected alive proxy to remain")
	}
}

func TestNoProxiesAvailable(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})
	_, err := se.GetProxy()
	if err == nil {
		t.Error("expected error when no proxies available")
	}
}

func TestFingerprints(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})

	expectedProfiles := []string{"chrome-120", "firefox-120", "safari-17", "edge-120", "curl-8"}
	for _, name := range expectedProfiles {
		profile, ok := se.Fingerprints.Profiles[name]
		if !ok {
			t.Errorf("missing profile: %s", name)
			continue
		}
		if profile.UserAgent == "" {
			t.Errorf("profile %s has empty UserAgent", name)
		}
		if profile.JA3Hash == "" {
			t.Errorf("profile %s has empty JA3Hash", name)
		}
		if len(profile.CipherSuites) == 0 {
			t.Errorf("profile %s has no CipherSuites", name)
		}
		if len(profile.Headers) == 0 {
			t.Errorf("profile %s has no Headers", name)
		}
	}
}

func TestSetFingerprint(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})

	if err := se.SetFingerprint("firefox-120"); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if se.Fingerprints.Active != "firefox-120" {
		t.Errorf("expected firefox-120, got %s", se.Fingerprints.Active)
	}

	if err := se.SetFingerprint("nonexistent"); err == nil {
		t.Error("expected error for unknown profile")
	}
}

func TestBuildRequest(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})

	req, err := se.BuildRequest("GET", "https://example.com", nil)
	if err != nil {
		t.Fatalf("BuildRequest failed: %v", err)
	}

	ua := req.Header.Get("User-Agent")
	if ua == "" {
		t.Error("User-Agent header is empty")
	}
	profile := se.getActiveProfile()
	if ua != profile.UserAgent {
		t.Errorf("User-Agent mismatch: got %q, want %q", ua, profile.UserAgent)
	}

	for k, v := range profile.Headers {
		got := req.Header.Get(k)
		if got != v {
			t.Errorf("header %s: got %q, want %q", k, got, v)
		}
	}

	stats := se.GetStats()
	if stats.RequestsMade != 1 {
		t.Errorf("expected 1 request made, got %d", stats.RequestsMade)
	}
}

func TestBuildRequestAfterFingerprintChange(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})
	_ = se.SetFingerprint("safari-17")

	req, err := se.BuildRequest("GET", "https://example.com", nil)
	if err != nil {
		t.Fatalf("BuildRequest failed: %v", err)
	}

	expected := se.Fingerprints.Profiles["safari-17"].UserAgent
	if req.Header.Get("User-Agent") != expected {
		t.Errorf("expected Safari UA, got %s", req.Header.Get("User-Agent"))
	}
}

func TestRotateIdentity(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})
	original := se.Fingerprints.Active

	se.RotateIdentity()
	if se.Identity.RotationCount != 1 {
		t.Errorf("expected rotation count 1, got %d", se.Identity.RotationCount)
	}

	rotated := false
	for i := 0; i < 20; i++ {
		se.RotateIdentity()
		if se.Fingerprints.Active != original {
			rotated = true
			break
		}
	}
	if !rotated {
		t.Log("fingerprint never changed in 20 rotations (possible but unlikely with 5 profiles)")
	}
}

func TestGetHTTPClient(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true, ProxyRotation: false})
	client := se.GetHTTPClient()
	if client == nil {
		t.Fatal("GetHTTPClient returned nil")
	}
	if client.Timeout != 30*time.Second {
		t.Errorf("expected 30s timeout, got %v", client.Timeout)
	}
}

func TestGetStats(t *testing.T) {
	se := NewStealthEngine(StealthConfig{Enabled: true})

	_, _ = se.BuildRequest("GET", "https://test1.com", nil)
	_, _ = se.BuildRequest("GET", "https://test2.com", nil)
	_ = se.SetFingerprint("firefox-120")
	_, _ = se.BuildRequest("GET", "https://test3.com", nil)

	stats := se.GetStats()
	if stats.RequestsMade != 3 {
		t.Errorf("expected 3 requests, got %d", stats.RequestsMade)
	}
	if stats.FingerprintsUsed["chrome-120"] != 2 {
		t.Errorf("expected chrome-120 used 2 times, got %d", stats.FingerprintsUsed["chrome-120"])
	}
	if stats.FingerprintsUsed["firefox-120"] != 1 {
		t.Errorf("expected firefox-120 used 1 time, got %d", stats.FingerprintsUsed["firefox-120"])
	}
}
