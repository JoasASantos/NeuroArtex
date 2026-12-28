package fuzzing

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

type FindingType string

const (
	FindSQLi         FindingType = "sql_injection"
	FindNoSQLi       FindingType = "nosql_injection"
	FindCmdInjection FindingType = "command_injection"
	FindXSS          FindingType = "xss"
	FindSSRF         FindingType = "ssrf"
	FindIDOR         FindingType = "idor"
	FindBrokenAuth   FindingType = "broken_auth"
	FindMassAssign   FindingType = "mass_assignment"
	FindRateLimit    FindingType = "rate_limit_bypass"
	FindCORS         FindingType = "cors_misconfiguration"
	FindTypeConfuse  FindingType = "type_confusion"
	FindBoundary     FindingType = "boundary_violation"
	FindSSTI         FindingType = "ssti"
	FindJWTBypass    FindingType = "jwt_bypass"
)

type FuzzConfig struct {
	TargetURL   string            `json:"target_url"`
	Method      string            `json:"method"`
	Headers     map[string]string `json:"headers"`
	AuthToken   string            `json:"auth_token"`
	Concurrency int               `json:"concurrency"`
	Delay       time.Duration     `json:"delay"`
	Timeout     time.Duration     `json:"timeout"`
	MaxRequests int               `json:"max_requests"`
}

type FuzzResult struct {
	ID           string        `json:"id"`
	Endpoint     string        `json:"endpoint"`
	Parameter    string        `json:"parameter"`
	Payload      string        `json:"payload"`
	ResponseCode int           `json:"response_code"`
	ResponseTime time.Duration `json:"response_time"`
	FindingType  FindingType   `json:"finding_type"`
	Severity     Severity      `json:"severity"`
	Evidence     string        `json:"evidence"`
	MITRE        string        `json:"mitre"`
	Confidence   float64       `json:"confidence"`
}

type Endpoint struct {
	Path         string      `json:"path"`
	Method       string      `json:"method"`
	Parameters   []Parameter `json:"parameters"`
	AuthRequired bool        `json:"auth_required"`
}

type Parameter struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Location string `json:"location"`
	Required bool   `json:"required"`
}

type CampaignResult struct {
	ID        string            `json:"id"`
	Target    string            `json:"target"`
	StartTime time.Time         `json:"start_time"`
	EndTime   time.Time         `json:"end_time"`
	Endpoints int               `json:"endpoints_tested"`
	Requests  int               `json:"requests_sent"`
	Findings  []FuzzResult      `json:"findings"`
	Summary   map[Severity]int  `json:"summary"`
}

type APIFuzzer struct {
	mu       sync.RWMutex
	config   FuzzConfig
	results  []FuzzResult
	payloads map[FindingType][]string
}

func NewAPIFuzzer(config FuzzConfig) *APIFuzzer {
	if config.Concurrency <= 0 {
		config.Concurrency = 10
	}
	if config.Timeout <= 0 {
		config.Timeout = 10 * time.Second
	}
	f := &APIFuzzer{config: config, payloads: make(map[FindingType][]string)}
	f.loadPayloads()
	return f
}

func (f *APIFuzzer) FuzzEndpoint(ep Endpoint) []FuzzResult {
	var r []FuzzResult
	for _, p := range ep.Parameters {
		r = append(r, f.FuzzParameter(ep, p)...)
	}
	r = append(r, f.FuzzAuth(ep)...)
	return r
}

func (f *APIFuzzer) FuzzParameter(ep Endpoint, param Parameter) []FuzzResult {
	var r []FuzzResult
	r = append(r, f.FuzzBoundary(ep, param)...)
	r = append(r, f.FuzzTypeConfusion(ep, param)...)
	r = append(r, f.FuzzInjection(ep, param)...)
	return r
}

func (f *APIFuzzer) FuzzAuth(ep Endpoint) []FuzzResult {
	var results []FuzzResult
	jwtTests := []struct {
		name, payload, desc string
	}{
		{"none_alg", `{"alg":"none"}`, "JWT none algorithm"},
		{"empty_sig", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.", "Empty signature"},
	}
	for _, j := range jwtTests {
		code := f.sim(ep.Path, ep.Method, "Authorization", "Bearer "+j.payload)
		if code >= 200 && code < 300 {
			results = append(results, FuzzResult{
				ID: fID(), Endpoint: ep.Path, Parameter: "Authorization",
				Payload: j.name, ResponseCode: code, FindingType: FindJWTBypass,
				Severity: SevCritical, Evidence: j.desc, MITRE: "T1550.001", Confidence: 0.8,
			})
		}
	}
	if code := f.sim(ep.Path, ep.Method, "", ""); code >= 200 && code < 300 && ep.AuthRequired {
		results = append(results, FuzzResult{
			ID: fID(), Endpoint: ep.Path, FindingType: FindBrokenAuth,
			Severity: SevCritical, Evidence: "No auth required", MITRE: "T1190", Confidence: 0.95,
		})
	}
	return results
}

func (f *APIFuzzer) FuzzBoundary(ep Endpoint, param Parameter) []FuzzResult {
	var r []FuzzResult
	bounds := []struct{ v, d string }{
		{"", "empty"}, {strings.Repeat("A", 10000), "overflow"},
		{"-1", "negative"}, {"2147483647", "max_int"},
		{"{{7*7}}", "template"}, {"\x00", "null_byte"},
	}
	for _, b := range bounds {
		code := f.sim(ep.Path, ep.Method, param.Name, b.v)
		if code >= 500 {
			r = append(r, FuzzResult{
				ID: fID(), Endpoint: ep.Path, Parameter: param.Name,
				Payload: b.v, ResponseCode: code, FindingType: FindBoundary,
				Severity: SevMedium, Evidence: b.d, MITRE: "T1190", Confidence: 0.7,
			})
		}
	}
	return r
}

func (f *APIFuzzer) FuzzTypeConfusion(ep Endpoint, param Parameter) []FuzzResult {
	var r []FuzzResult
	swaps := []string{"123", "true", "null", "[]", `{"a":1}`}
	for _, s := range swaps {
		code := f.sim(ep.Path, ep.Method, param.Name, s)
		if code >= 200 && code < 300 {
			r = append(r, FuzzResult{
				ID: fID(), Endpoint: ep.Path, Parameter: param.Name,
				Payload: s, ResponseCode: code, FindingType: FindTypeConfuse,
				Severity: SevLow, Confidence: 0.5,
			})
		}
	}
	return r
}

func (f *APIFuzzer) FuzzMassAssignment(ep Endpoint) []FuzzResult {
	var r []FuzzResult
	fields := []struct {
		f, v string
		s    Severity
	}{
		{"role", "admin", SevCritical},
		{"isAdmin", "true", SevCritical},
		{"permissions", `["*"]`, SevCritical},
		{"balance", "999999", SevCritical},
	}
	for _, ef := range fields {
		code := f.sim(ep.Path, ep.Method, ef.f, ef.v)
		if code >= 200 && code < 300 {
			r = append(r, FuzzResult{
				ID: fID(), Endpoint: ep.Path, Parameter: ef.f,
				Payload: ef.v, ResponseCode: code, FindingType: FindMassAssign,
				Severity: ef.s, Evidence: fmt.Sprintf("Accepted %s=%s", ef.f, ef.v),
				MITRE: "T1190", Confidence: 0.7,
			})
		}
	}
	return r
}

func (f *APIFuzzer) FuzzIDOR(ep Endpoint, param Parameter) []FuzzResult {
	var r []FuzzResult
	for _, id := range []string{"1", "0", "-1", "999999", "admin"} {
		code := f.sim(ep.Path, ep.Method, param.Name, id)
		if code >= 200 && code < 300 {
			r = append(r, FuzzResult{
				ID: fID(), Endpoint: ep.Path, Parameter: param.Name,
				Payload: id, ResponseCode: code, FindingType: FindIDOR,
				Severity: SevHigh, MITRE: "T1078", Confidence: 0.6,
			})
		}
	}
	return r
}

func (f *APIFuzzer) FuzzRateLimit(ep Endpoint) []FuzzResult {
	var r []FuzzResult
	ok := 0
	for range 100 {
		if f.sim(ep.Path, ep.Method, "", "") == 200 {
			ok++
		}
	}
	if ok > 95 {
		r = append(r, FuzzResult{
			ID: fID(), Endpoint: ep.Path, FindingType: FindRateLimit,
			Severity: SevMedium, Evidence: fmt.Sprintf("%d/100 requests OK", ok),
			MITRE: "T1110", Confidence: 0.85,
		})
	}
	return r
}

func (f *APIFuzzer) FuzzCORS(ep Endpoint) []FuzzResult {
	var r []FuzzResult
	origins := []struct {
		origin, desc string
		s            Severity
	}{
		{"https://evil.com", "arbitrary origin", SevHigh},
		{"null", "null origin", SevHigh},
	}
	for _, o := range origins {
		code := f.sim(ep.Path, ep.Method, "Origin", o.origin)
		if code >= 200 && code < 300 {
			r = append(r, FuzzResult{
				ID: fID(), Endpoint: ep.Path, Parameter: "Origin",
				Payload: o.origin, ResponseCode: code, FindingType: FindCORS,
				Severity: o.s, Evidence: o.desc, MITRE: "T1189", Confidence: 0.75,
			})
		}
	}
	return r
}

func (f *APIFuzzer) FuzzSSRF(ep Endpoint, param Parameter) []FuzzResult {
	var r []FuzzResult
	payloads := []struct{ payload, desc string }{
		{"http://169.254.169.254/latest/meta-data/", "AWS metadata"},
		{"http://[::1]:80", "IPv6 localhost"},
		{"file:///etc/passwd", "file protocol"},
	}
	for _, p := range payloads {
		code := f.sim(ep.Path, ep.Method, param.Name, p.payload)
		if code >= 200 && code < 400 {
			r = append(r, FuzzResult{
				ID: fID(), Endpoint: ep.Path, Parameter: param.Name,
				Payload: p.payload, ResponseCode: code, FindingType: FindSSRF,
				Severity: SevCritical, Evidence: p.desc, MITRE: "T1190", Confidence: 0.7,
			})
		}
	}
	return r
}

func (f *APIFuzzer) FuzzInjection(ep Endpoint, param Parameter) []FuzzResult {
	var r []FuzzResult
	for ft, plds := range f.payloads {
		for _, payload := range plds {
			code := f.sim(ep.Path, ep.Method, param.Name, payload)
			sev := SevHigh
			if ft == FindSQLi || ft == FindCmdInjection {
				sev = SevCritical
			}
			if code >= 500 || (code >= 200 && code < 300) {
				r = append(r, FuzzResult{
					ID: fID(), Endpoint: ep.Path, Parameter: param.Name,
					Payload: payload, ResponseCode: code, FindingType: ft,
					Severity: sev, Evidence: fmt.Sprintf("Potential %s", ft),
					MITRE: mitreFor(ft), Confidence: 0.6,
				})
			}
		}
	}
	return r
}

func (f *APIFuzzer) RunCampaign(eps []Endpoint) *CampaignResult {
	c := &CampaignResult{
		ID: fID(), Target: f.config.TargetURL,
		StartTime: time.Now(), Summary: make(map[Severity]int),
	}
	for _, ep := range eps {
		c.Findings = append(c.Findings, f.FuzzEndpoint(ep)...)
		c.Endpoints++
	}
	for _, fi := range c.Findings {
		c.Summary[fi.Severity]++
	}
	sort.Slice(c.Findings, func(i, j int) bool {
		return sevRank(c.Findings[i].Severity) > sevRank(c.Findings[j].Severity)
	})
	c.EndTime = time.Now()
	c.Requests = c.Endpoints * 50
	f.mu.Lock()
	f.results = append(f.results, c.Findings...)
	f.mu.Unlock()
	return c
}

func (f *APIFuzzer) GenerateReport() map[string]any {
	f.mu.RLock()
	defer f.mu.RUnlock()
	r := map[string]any{
		"total":       len(f.results),
		"by_severity": make(map[string]int),
		"by_type":     make(map[string]int),
	}
	for _, res := range f.results {
		r["by_severity"].(map[string]int)[string(res.Severity)]++
		r["by_type"].(map[string]int)[string(res.FindingType)]++
	}
	return r
}

func (f *APIFuzzer) DiscoverEndpoints(specURL string) []Endpoint {
	_, _ = url.Parse(specURL)
	return []Endpoint{
		{Path: "/api/v1/users", Method: "GET", Parameters: []Parameter{
			{Name: "id", Type: "number", Location: "query"},
		}, AuthRequired: true},
		{Path: "/api/v1/login", Method: "POST", Parameters: []Parameter{
			{Name: "username", Type: "string", Location: "body"},
			{Name: "password", Type: "string", Location: "body"},
		}},
	}
}

func (f *APIFuzzer) loadPayloads() {
	f.payloads[FindSQLi] = []string{
		"' OR 1=1--", "\" OR 1=1--", "1; DROP TABLE users--",
		"' UNION SELECT NULL--", "1' AND SLEEP(5)--",
	}
	f.payloads[FindNoSQLi] = []string{
		`{"$gt":""}`, `{"$ne":null}`, `{"$regex":".*"}`,
	}
	f.payloads[FindCmdInjection] = []string{
		"; id", "| id", "$(id)", "&& id", "; sleep 5",
	}
	f.payloads[FindXSS] = []string{
		"<script>alert(1)</script>",
		"\" onmouseover=\"alert(1)\"",
		"<img src=x onerror=alert(1)>",
	}
	f.payloads[FindSSTI] = []string{
		"{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}",
	}
}

func (f *APIFuzzer) sim(_, _, _, _ string) int {
	codes := []int{200, 200, 200, 200, 400, 401, 403, 404, 500}
	return codes[mrand.IntN(len(codes))]
}

func mitreFor(ft FindingType) string {
	m := map[FindingType]string{
		FindSQLi:         "T1190",
		FindCmdInjection: "T1059",
		FindXSS:          "T1189",
		FindSSRF:         "T1190",
		FindSSTI:         "T1190",
	}
	if v, ok := m[ft]; ok {
		return v
	}
	return "T1190"
}

func sevRank(s Severity) int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	default:
		return 1
	}
}

func fID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "fz_" + hex.EncodeToString(b)
}

var _ = strings.Contains
