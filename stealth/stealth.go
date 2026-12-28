package stealth

import (
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type StealthEngine struct {
	Config       StealthConfig
	ProxyPool    *ProxyPool
	Fingerprints *FingerprintManager
	Identity     *IdentityManager
	stats        stealthStatsInternal
	mu           sync.RWMutex
}

type StealthConfig struct {
	Enabled          bool
	ProxyRotation    bool
	TLSImpersonation bool
	BrowserEmulation bool
	TrafficShaping   bool
	TorEnabled       bool
	MaxRetries       int
	RotationInterval time.Duration
}

type ProxyPool struct {
	Proxies     []ProxyEntry
	Current     int
	Strategy    RotationStrategy
	HealthCheck bool
	mu          sync.Mutex
}

type ProxyEntry struct {
	Protocol string
	Host     string
	Port     int
	Username string
	Password string
	Country  string
	Latency  time.Duration
	Alive    bool
	LastUsed time.Time
}

type RotationStrategy string

const (
	RoundRobin   RotationStrategy = "round_robin"
	Random       RotationStrategy = "random"
	Geographic   RotationStrategy = "geographic"
	LeastLatency RotationStrategy = "least_latency"
)

type FingerprintManager struct {
	Profiles map[string]TLSProfile
	Active   string
	mu       sync.RWMutex
}

type TLSProfile struct {
	Name         string
	UserAgent    string
	JA3Hash      string
	JA4Hash      string
	CipherSuites []uint16
	Extensions   []uint16
	Curves       []uint16
	Headers      map[string]string
}

type IdentityManager struct {
	CurrentProxy       *ProxyEntry
	CurrentFingerprint string
	RotationCount      int
}

type stealthStatsInternal struct {
	RequestsMade     int64
	ProxiesRotated   int64
	FingerprintsUsed map[string]int64
	WAFBypasses      int64
	WAFBlocks        int64
	TotalLatency     int64
	mu               sync.Mutex
}

type StealthStats struct {
	RequestsMade     int64
	ProxiesRotated   int64
	FingerprintsUsed map[string]int64
	WAFBypasses      int64
	WAFBlocks        int64
	AvgLatency       time.Duration
}

func defaultProfiles() map[string]TLSProfile {
	return map[string]TLSProfile{
		"chrome-120": {
			Name:      "chrome-120",
			UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
			JA3Hash:   "cd08e31494f9531f560d64c695473da9",
			JA4Hash:   "t13d1517h2_8daaf6152771_b0da82dd1658",
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
			Extensions: []uint16{0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17513, 21},
			Curves:     []uint16{uint16(tls.X25519), uint16(tls.CurveP256), uint16(tls.CurveP384)},
			Headers: map[string]string{
				"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
				"Accept-Language":           "en-US,en;q=0.9",
				"Accept-Encoding":           "gzip, deflate, br",
				"Sec-Ch-Ua":                `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`,
				"Sec-Ch-Ua-Mobile":          "?0",
				"Sec-Ch-Ua-Platform":        `"Windows"`,
				"Sec-Fetch-Dest":            "document",
				"Sec-Fetch-Mode":            "navigate",
				"Sec-Fetch-Site":            "none",
				"Sec-Fetch-User":            "?1",
				"Upgrade-Insecure-Requests": "1",
			},
		},
		"firefox-120": {
			Name:      "firefox-120",
			UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
			JA3Hash:   "e4d9fb0ced8b6b1a35ba0a2d8e7a8b1b",
			JA4Hash:   "t13d1516h2_8daaf6152771_e5627efa2ab1",
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			Extensions: []uint16{0, 23, 65281, 10, 11, 35, 16, 5, 51, 43, 13, 45, 28, 21},
			Curves:     []uint16{uint16(tls.X25519), uint16(tls.CurveP256), uint16(tls.CurveP384)},
			Headers: map[string]string{
				"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
				"Accept-Language": "en-US,en;q=0.5",
				"Accept-Encoding": "gzip, deflate, br",
				"DNT":            "1",
				"Connection":     "keep-alive",
				"Upgrade-Insecure-Requests": "1",
				"Sec-Fetch-Dest":            "document",
				"Sec-Fetch-Mode":            "navigate",
				"Sec-Fetch-Site":            "none",
				"Sec-Fetch-User":            "?1",
			},
		},
		"safari-17": {
			Name:      "safari-17",
			UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
			JA3Hash:   "773906b0efdefa24a7f2b8eb6985bf37",
			JA4Hash:   "t13d1715h2_5b57614c22b0_3d5424432f57",
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
			Extensions: []uint16{0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27, 21},
			Curves:     []uint16{uint16(tls.X25519), uint16(tls.CurveP256), uint16(tls.CurveP384)},
			Headers: map[string]string{
				"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
				"Accept-Language": "en-US,en;q=0.9",
				"Accept-Encoding": "gzip, deflate, br",
				"Connection":     "keep-alive",
			},
		},
		"edge-120": {
			Name:      "edge-120",
			UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
			JA3Hash:   "cd08e31494f9531f560d64c695473da9",
			JA4Hash:   "t13d1517h2_8daaf6152771_b0da82dd1658",
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
			Extensions: []uint16{0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17513, 21},
			Curves:     []uint16{uint16(tls.X25519), uint16(tls.CurveP256), uint16(tls.CurveP384)},
			Headers: map[string]string{
				"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8",
				"Accept-Language":           "en-US,en;q=0.9",
				"Accept-Encoding":           "gzip, deflate, br",
				"Sec-Ch-Ua":                `"Not_A Brand";v="8", "Chromium";v="120", "Microsoft Edge";v="120"`,
				"Sec-Ch-Ua-Mobile":          "?0",
				"Sec-Ch-Ua-Platform":        `"Windows"`,
				"Sec-Fetch-Dest":            "document",
				"Sec-Fetch-Mode":            "navigate",
				"Sec-Fetch-Site":            "none",
				"Sec-Fetch-User":            "?1",
				"Upgrade-Insecure-Requests": "1",
			},
		},
		"curl-8": {
			Name:      "curl-8",
			UserAgent: "curl/8.4.0",
			JA3Hash:   "473cd7cb9faa642487833a0eba8adeb4",
			JA4Hash:   "t13d1510h2_8daaf6152771_97f8aa674fd9",
			CipherSuites: []uint16{
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
			Extensions: []uint16{0, 23, 65281, 10, 11, 35, 16, 5, 13, 51, 45, 43, 21},
			Curves:     []uint16{uint16(tls.X25519), uint16(tls.CurveP256)},
			Headers: map[string]string{
				"Accept": "*/*",
			},
		},
	}
}

func NewStealthEngine(config StealthConfig) *StealthEngine {
	if config.MaxRetries == 0 {
		config.MaxRetries = 3
	}
	if config.RotationInterval == 0 {
		config.RotationInterval = 30 * time.Second
	}

	profiles := defaultProfiles()
	return &StealthEngine{
		Config: config,
		ProxyPool: &ProxyPool{
			Strategy: RoundRobin,
		},
		Fingerprints: &FingerprintManager{
			Profiles: profiles,
			Active:   "chrome-120",
		},
		Identity: &IdentityManager{},
		stats: stealthStatsInternal{
			FingerprintsUsed: make(map[string]int64),
		},
	}
}

func (se *StealthEngine) AddProxy(proxy ProxyEntry) error {
	if proxy.Host == "" {
		return fmt.Errorf("proxy host is required")
	}
	if proxy.Port <= 0 || proxy.Port > 65535 {
		return fmt.Errorf("invalid proxy port: %d", proxy.Port)
	}
	proxy.Alive = true
	proxy.LastUsed = time.Time{}
	se.ProxyPool.mu.Lock()
	defer se.ProxyPool.mu.Unlock()
	se.ProxyPool.Proxies = append(se.ProxyPool.Proxies, proxy)
	return nil
}

func (se *StealthEngine) GetProxy() (*ProxyEntry, error) {
	se.ProxyPool.mu.Lock()
	defer se.ProxyPool.mu.Unlock()

	alive := make([]int, 0)
	for i, p := range se.ProxyPool.Proxies {
		if p.Alive {
			alive = append(alive, i)
		}
	}
	if len(alive) == 0 {
		return nil, fmt.Errorf("no alive proxies available")
	}

	var idx int
	switch se.ProxyPool.Strategy {
	case Random:
		idx = alive[rand.Intn(len(alive))]
	case LeastLatency:
		sort.Slice(alive, func(i, j int) bool {
			return se.ProxyPool.Proxies[alive[i]].Latency < se.ProxyPool.Proxies[alive[j]].Latency
		})
		idx = alive[0]
	case Geographic:
		idx = alive[0]
	default: // RoundRobin
		pos := se.ProxyPool.Current % len(alive)
		idx = alive[pos]
		se.ProxyPool.Current++
	}

	se.ProxyPool.Proxies[idx].LastUsed = time.Now()
	atomic.AddInt64(&se.stats.ProxiesRotated, 1)
	p := se.ProxyPool.Proxies[idx]
	return &p, nil
}

func (se *StealthEngine) RemoveDeadProxies() int {
	se.ProxyPool.mu.Lock()
	defer se.ProxyPool.mu.Unlock()

	alive := make([]ProxyEntry, 0, len(se.ProxyPool.Proxies))
	removed := 0
	for _, p := range se.ProxyPool.Proxies {
		if p.Alive {
			alive = append(alive, p)
		} else {
			removed++
		}
	}
	se.ProxyPool.Proxies = alive
	se.ProxyPool.Current = 0
	return removed
}

func (se *StealthEngine) SetFingerprint(profile string) error {
	se.Fingerprints.mu.Lock()
	defer se.Fingerprints.mu.Unlock()

	if _, ok := se.Fingerprints.Profiles[profile]; !ok {
		return fmt.Errorf("unknown fingerprint profile: %s", profile)
	}
	se.Fingerprints.Active = profile
	return nil
}

func (se *StealthEngine) getActiveProfile() TLSProfile {
	se.Fingerprints.mu.RLock()
	defer se.Fingerprints.mu.RUnlock()
	return se.Fingerprints.Profiles[se.Fingerprints.Active]
}

func (se *StealthEngine) GetHTTPClient() *http.Client {
	profile := se.getActiveProfile()

	tlsConfig := &tls.Config{
		CipherSuites:       profile.CipherSuites,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences: func() []tls.CurveID {
			curves := make([]tls.CurveID, len(profile.Curves))
			for i, c := range profile.Curves {
				curves[i] = tls.CurveID(c)
			}
			return curves
		}(),
	}

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
	}

	se.ProxyPool.mu.Lock()
	aliveCount := 0
	for _, p := range se.ProxyPool.Proxies {
		if p.Alive {
			aliveCount++
		}
	}
	se.ProxyPool.mu.Unlock()

	if se.Config.ProxyRotation && aliveCount > 0 {
		proxy, err := se.GetProxy()
		if err == nil {
			proxyURL := &url.URL{
				Scheme: proxy.Protocol,
				Host:   fmt.Sprintf("%s:%d", proxy.Host, proxy.Port),
			}
			if proxy.Username != "" {
				proxyURL.User = url.UserPassword(proxy.Username, proxy.Password)
			}
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}

	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}
}

func (se *StealthEngine) BuildRequest(method, targetURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequest(method, targetURL, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	profile := se.getActiveProfile()
	req.Header.Set("User-Agent", profile.UserAgent)
	for k, v := range profile.Headers {
		req.Header.Set(k, v)
	}

	se.stats.mu.Lock()
	se.stats.FingerprintsUsed[profile.Name]++
	se.stats.mu.Unlock()
	atomic.AddInt64(&se.stats.RequestsMade, 1)

	return req, nil
}

func (se *StealthEngine) RotateIdentity() {
	profiles := make([]string, 0, len(se.Fingerprints.Profiles))
	se.Fingerprints.mu.RLock()
	for name := range se.Fingerprints.Profiles {
		profiles = append(profiles, name)
	}
	se.Fingerprints.mu.RUnlock()

	if len(profiles) > 0 {
		newProfile := profiles[rand.Intn(len(profiles))]
		_ = se.SetFingerprint(newProfile)
	}

	se.mu.Lock()
	se.Identity.RotationCount++
	se.mu.Unlock()
}

func (se *StealthEngine) CloudflareBypass(targetURL string) (*http.Response, error) {
	_ = se.SetFingerprint("chrome-120")
	req, err := se.BuildRequest("GET", targetURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Cache-Control", "max-age=0")
	req.Header.Set("Sec-Ch-Ua", `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`)

	client := se.GetHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		atomic.AddInt64(&se.stats.WAFBlocks, 1)
		return nil, fmt.Errorf("cloudflare bypass failed: %w", err)
	}

	if resp.StatusCode == 403 || resp.StatusCode == 503 {
		atomic.AddInt64(&se.stats.WAFBlocks, 1)
		return resp, fmt.Errorf("cloudflare challenge detected (status %d)", resp.StatusCode)
	}

	atomic.AddInt64(&se.stats.WAFBypasses, 1)
	return resp, nil
}

func (se *StealthEngine) AkamaiBypass(targetURL string) (*http.Response, error) {
	_ = se.SetFingerprint("chrome-120")
	req, err := se.BuildRequest("GET", targetURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Sec-Ch-Ua", `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`)
	req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)

	client := se.GetHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		atomic.AddInt64(&se.stats.WAFBlocks, 1)
		return nil, fmt.Errorf("akamai bypass failed: %w", err)
	}

	if resp.StatusCode == 403 {
		atomic.AddInt64(&se.stats.WAFBlocks, 1)
		return resp, fmt.Errorf("akamai block detected (status %d)", resp.StatusCode)
	}

	atomic.AddInt64(&se.stats.WAFBypasses, 1)
	return resp, nil
}

func (se *StealthEngine) DataDomeBypass(targetURL string) (*http.Response, error) {
	_ = se.SetFingerprint("firefox-120")
	req, err := se.BuildRequest("GET", targetURL, nil)
	if err != nil {
		return nil, err
	}

	client := se.GetHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		atomic.AddInt64(&se.stats.WAFBlocks, 1)
		return nil, fmt.Errorf("datadome bypass failed: %w", err)
	}

	if resp.StatusCode == 403 {
		atomic.AddInt64(&se.stats.WAFBlocks, 1)
		return resp, fmt.Errorf("datadome block detected (status %d)", resp.StatusCode)
	}

	atomic.AddInt64(&se.stats.WAFBypasses, 1)
	return resp, nil
}

func (se *StealthEngine) GenericWAFBypass(targetURL string, wafType string) (*http.Response, error) {
	switch wafType {
	case "cloudflare":
		return se.CloudflareBypass(targetURL)
	case "akamai":
		return se.AkamaiBypass(targetURL)
	case "datadome":
		return se.DataDomeBypass(targetURL)
	}

	for attempt := 0; attempt < se.Config.MaxRetries; attempt++ {
		se.RotateIdentity()
		req, err := se.BuildRequest("GET", targetURL, nil)
		if err != nil {
			continue
		}

		client := se.GetHTTPClient()
		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		if resp.StatusCode != 403 && resp.StatusCode != 429 && resp.StatusCode != 503 {
			atomic.AddInt64(&se.stats.WAFBypasses, 1)
			return resp, nil
		}
		if resp.Body != nil {
			resp.Body.Close()
		}
	}

	atomic.AddInt64(&se.stats.WAFBlocks, 1)
	return nil, fmt.Errorf("WAF bypass failed after %d attempts for %s", se.Config.MaxRetries, wafType)
}

func (se *StealthEngine) GetStats() StealthStats {
	se.stats.mu.Lock()
	defer se.stats.mu.Unlock()

	fpCopy := make(map[string]int64, len(se.stats.FingerprintsUsed))
	for k, v := range se.stats.FingerprintsUsed {
		fpCopy[k] = v
	}

	count := atomic.LoadInt64(&se.stats.RequestsMade)
	var avg time.Duration
	if count > 0 {
		avg = time.Duration(atomic.LoadInt64(&se.stats.TotalLatency) / count)
	}

	return StealthStats{
		RequestsMade:     atomic.LoadInt64(&se.stats.RequestsMade),
		ProxiesRotated:   atomic.LoadInt64(&se.stats.ProxiesRotated),
		FingerprintsUsed: fpCopy,
		WAFBypasses:      atomic.LoadInt64(&se.stats.WAFBypasses),
		WAFBlocks:        atomic.LoadInt64(&se.stats.WAFBlocks),
		AvgLatency:       avg,
	}
}
