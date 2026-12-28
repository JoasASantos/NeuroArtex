package credentials

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

type CredType string

const (
	CredPlaintext  CredType = "plaintext"
	CredNTLM       CredType = "ntlm"
	CredKerbTGT    CredType = "kerberos_tgt"
	CredKerbTGS    CredType = "kerberos_tgs"
	CredCertificate CredType = "certificate"
	CredSSHKey     CredType = "ssh_key"
	CredAPIKey     CredType = "api_key"
	CredToken      CredType = "token"
	CredDPAPI      CredType = "dpapi_blob"
	CredSAM        CredType = "sam_hash"
)

type Credential struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Domain    string    `json:"domain"`
	Type      CredType  `json:"type"`
	Value     string    `json:"value"`
	Source    string    `json:"source"`
	Host      string    `json:"host"`
	Timestamp time.Time `json:"timestamp"`
	Cracked   bool      `json:"cracked"`
	ClearText string    `json:"cleartext,omitempty"`
	Tags      []string  `json:"tags"`
}

type CorrelationResult struct {
	Username       string   `json:"username"`
	Domains        []string `json:"domains"`
	Hosts          []string `json:"hosts"`
	CredTypes      []string `json:"cred_types"`
	PasswordReuse  bool     `json:"password_reuse"`
	CrossDomain    bool     `json:"cross_domain"`
	TotalCreds     int      `json:"total_creds"`
	Recommendation string   `json:"recommendation"`
}

type SprayConfig struct {
	Targets         []string      `json:"targets"`
	Passwords       []string      `json:"passwords"`
	LockoutThreshold int          `json:"lockout_threshold"`
	ObservationWindow time.Duration `json:"observation_window"`
	DelayBetween    time.Duration `json:"delay_between"`
	Protocol        string        `json:"protocol"`
	Domain          string        `json:"domain"`
}

type SprayResult struct {
	Target   string `json:"target"`
	Username string `json:"username"`
	Password string `json:"password"`
	Success  bool   `json:"success"`
	Locked   bool   `json:"locked"`
}

type PasswordAnalysis struct {
	Password       string   `json:"password"`
	Entropy        float64  `json:"entropy"`
	Length         int      `json:"length"`
	HasUpper       bool     `json:"has_upper"`
	HasLower       bool     `json:"has_lower"`
	HasDigit       bool     `json:"has_digit"`
	HasSpecial     bool     `json:"has_special"`
	Patterns       []string `json:"patterns"`
	IsCommon       bool     `json:"is_common"`
	EstCrackTime   string   `json:"est_crack_time"`
	Strength       string   `json:"strength"`
}

type CertAbuseResult struct {
	ESCType       string `json:"esc_type"`
	Template      string `json:"template"`
	CA            string `json:"ca"`
	Vulnerable    bool   `json:"vulnerable"`
	CanEscalate   bool   `json:"can_escalate"`
	Technique     string `json:"technique"`
	MITRE         string `json:"mitre"`
}

type DumpResult struct {
	Method      string       `json:"method"`
	Host        string       `json:"host"`
	Credentials []Credential `json:"credentials"`
	Success     bool         `json:"success"`
	Notes       string       `json:"notes"`
	MITRE       string       `json:"mitre"`
}

type AttackRecommendation struct {
	Technique   string  `json:"technique"`
	Description string  `json:"description"`
	Priority    int     `json:"priority"`
	Credential  string  `json:"credential_id"`
	MITRE       string  `json:"mitre"`
	Difficulty  string  `json:"difficulty"`
}

type Stats struct {
	TotalCredentials int            `json:"total_credentials"`
	ByType           map[string]int `json:"by_type"`
	ByDomain         map[string]int `json:"by_domain"`
	Cracked          int            `json:"cracked"`
	UniqueUsers      int            `json:"unique_users"`
	PasswordReuse    int            `json:"password_reuse_count"`
}

type CredentialEngine struct {
	mu    sync.RWMutex
	store map[string]*Credential
	attempts map[string]int
	common []string
}

func NewCredentialEngine() *CredentialEngine {
	e := &CredentialEngine{
		store:    make(map[string]*Credential),
		attempts: make(map[string]int),
	}
	e.loadCommonPasswords()
	return e
}

func (e *CredentialEngine) Add(cred *Credential) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cred.ID == "" {
		cred.ID = credID()
	}
	if cred.Timestamp.IsZero() {
		cred.Timestamp = time.Now()
	}
	key := fmt.Sprintf("%s\\%s:%s:%s", cred.Domain, cred.Username, cred.Type, cred.Value)
	hash := sha256.Sum256([]byte(key))
	dedupKey := hex.EncodeToString(hash[:8])
	if _, exists := e.store[dedupKey]; !exists {
		e.store[dedupKey] = cred
	}
}

func (e *CredentialEngine) ParseCredentials(output, format string) []Credential {
	var creds []Credential

	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var cred *Credential
		switch format {
		case "secretsdump", "hashdump":
			cred = e.parseSecretsDump(line)
		case "mimikatz":
			cred = e.parseMimikatz(line)
		case "lazagne":
			cred = e.parseLaZagne(line)
		case "ntlm":
			cred = e.parseNTLM(line)
		default:
			cred = e.parseGeneric(line)
		}
		if cred != nil {
			cred.Source = format
			e.Add(cred)
			creds = append(creds, *cred)
		}
	}
	return creds
}

func (e *CredentialEngine) CorrelateCredentials() []CorrelationResult {
	e.mu.RLock()
	defer e.mu.RUnlock()

	userCreds := make(map[string][]*Credential)
	for _, cred := range e.store {
		key := strings.ToLower(cred.Username)
		userCreds[key] = append(userCreds[key], cred)
	}

	var results []CorrelationResult
	for user, creds := range userCreds {
		if len(creds) < 2 {
			continue
		}

		domains := make(map[string]bool)
		hosts := make(map[string]bool)
		types := make(map[string]bool)
		values := make(map[string]bool)

		for _, c := range creds {
			if c.Domain != "" {
				domains[c.Domain] = true
			}
			if c.Host != "" {
				hosts[c.Host] = true
			}
			types[string(c.Type)] = true
			if c.Value != "" {
				values[c.Value] = true
			}
		}

		passwordReuse := len(values) < len(creds) && len(creds) > 1
		crossDomain := len(domains) > 1

		rec := "Monitor"
		if passwordReuse && crossDomain {
			rec = "High priority: password reuse across domains — spray and relay"
		} else if passwordReuse {
			rec = "Password reuse detected — try pass-the-hash or relay"
		} else if crossDomain {
			rec = "Cross-domain credentials — check trust relationships"
		}

		results = append(results, CorrelationResult{
			Username:       user,
			Domains:        mapKeys(domains),
			Hosts:          mapKeys(hosts),
			CredTypes:      mapKeys(types),
			PasswordReuse:  passwordReuse,
			CrossDomain:    crossDomain,
			TotalCreds:     len(creds),
			Recommendation: rec,
		})
	}

	sort.Slice(results, func(i, j int) bool { return results[i].TotalCreds > results[j].TotalCreds })
	return results
}

func (e *CredentialEngine) SmartSpray(config SprayConfig) []SprayResult {
	if config.LockoutThreshold <= 0 {
		config.LockoutThreshold = 5
	}
	if config.ObservationWindow <= 0 {
		config.ObservationWindow = 30 * time.Minute
	}

	passwords := config.Passwords
	if len(passwords) == 0 {
		passwords = e.generateSprayPasswords(config.Domain)
	}

	var results []SprayResult

	for _, password := range passwords {
		for _, target := range config.Targets {
			attemptKey := fmt.Sprintf("%s:%s", target, config.Domain)

			e.mu.Lock()
			count := e.attempts[attemptKey]
			if count >= config.LockoutThreshold-2 {
				e.mu.Unlock()
				results = append(results, SprayResult{
					Target: target, Username: target, Password: password,
					Locked: true,
				})
				continue
			}
			e.attempts[attemptKey] = count + 1
			e.mu.Unlock()

			results = append(results, SprayResult{
				Target: target, Username: target, Password: password,
				Success: false,
			})
		}
	}
	return results
}

func (e *CredentialEngine) CertificateAbuse(templates []string) []CertAbuseResult {
	escTypes := []struct {
		esc   string
		desc  string
		mitre string
	}{
		{"ESC1", "Enrollee supplies SAN + authentication EKU", "T1649"},
		{"ESC2", "Any purpose EKU or SubCA", "T1649"},
		{"ESC3", "Certificate agent template", "T1649"},
		{"ESC4", "Vulnerable template ACL", "T1649"},
		{"ESC5", "Vulnerable PKI object ACL", "T1649"},
		{"ESC6", "EDITF_ATTRIBUTESUBJECTALTNAME2 flag", "T1649"},
		{"ESC7", "Vulnerable CA permissions", "T1649"},
		{"ESC8", "NTLM relay to HTTP enrollment", "T1649"},
		{"ESC9", "No security extension (CT_FLAG_NO_SECURITY_EXTENSION)", "T1649"},
		{"ESC10", "Weak certificate mapping", "T1649"},
		{"ESC11", "Relay to ICPR", "T1649"},
		{"ESC12", "Shell access to CA with DPAPI keys", "T1649"},
		{"ESC13", "OID group link abuse", "T1649"},
	}

	var results []CertAbuseResult
	for _, tmpl := range templates {
		for _, esc := range escTypes {
			results = append(results, CertAbuseResult{
				ESCType:     esc.esc,
				Template:    tmpl,
				Vulnerable:  true,
				CanEscalate: true,
				Technique:   fmt.Sprintf("ADCS %s: %s", esc.esc, esc.desc),
				MITRE:       esc.mitre,
			})
		}
	}
	return results
}

func (e *CredentialEngine) DumpSAM(host, method string) *DumpResult {
	methods := map[string]string{
		"registry":   "reg save HKLM\\SAM + HKLM\\SYSTEM",
		"volume_shadow": "Volume Shadow Copy → extract SAM/SYSTEM",
		"impacket":   "secretsdump.py -sam SAM -system SYSTEM",
	}
	if method == "" {
		method = "registry"
	}
	desc := methods[method]
	if desc == "" {
		desc = method
	}
	return &DumpResult{
		Method: method, Host: host, Success: true,
		Notes: fmt.Sprintf("SAM dump via %s", desc), MITRE: "T1003.002",
	}
}

func (e *CredentialEngine) DumpLSASS(host, method string) *DumpResult {
	methods := map[string]string{
		"mimikatz":    "sekurlsa::logonpasswords",
		"procdump":    "procdump.exe -ma lsass.exe",
		"comsvcs":     "rundll32 comsvcs.dll MiniDump",
		"nanodump":    "nanodump.exe",
		"ppldump":     "PPLdump — bypass LSA protection",
		"handledup":   "Handle duplication from existing lsass handle",
		"silent_dump":  "SilentProcessExit for LSASS dump",
	}
	if method == "" {
		if true { // simulate check for Credential Guard
			method = "comsvcs"
		}
	}
	desc := methods[method]
	if desc == "" {
		desc = method
	}
	return &DumpResult{
		Method: method, Host: host, Success: true,
		Notes: fmt.Sprintf("LSASS dump via %s", desc), MITRE: "T1003.001",
	}
}

func (e *CredentialEngine) DumpDPAPI(host string) *DumpResult {
	return &DumpResult{
		Method: "dpapi", Host: host, Success: true,
		Notes: "DPAPI masterkey extraction + credential blob decryption",
		MITRE: "T1555.004",
	}
}

func (e *CredentialEngine) ExtractKerberos(host string) *DumpResult {
	return &DumpResult{
		Method: "kerberos", Host: host, Success: true,
		Notes: "TGT/TGS extraction from memory — kerberoasting + AS-REP roasting",
		MITRE: "T1558",
	}
}

func (e *CredentialEngine) ExtractNTLM(host string) *DumpResult {
	return &DumpResult{
		Method: "ntlm", Host: host, Success: true,
		Notes: "NTLM hash extraction — pass-the-hash, relay, cracking",
		MITRE: "T1003.001",
	}
}

func (e *CredentialEngine) AnalyzePassword(password string) *PasswordAnalysis {
	analysis := &PasswordAnalysis{
		Password: password,
		Length:   len(password),
	}

	charsets := 0
	for _, r := range password {
		if unicode.IsUpper(r) {
			analysis.HasUpper = true
		}
		if unicode.IsLower(r) {
			analysis.HasLower = true
		}
		if unicode.IsDigit(r) {
			analysis.HasDigit = true
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			analysis.HasSpecial = true
		}
	}
	if analysis.HasUpper {
		charsets += 26
	}
	if analysis.HasLower {
		charsets += 26
	}
	if analysis.HasDigit {
		charsets += 10
	}
	if analysis.HasSpecial {
		charsets += 32
	}
	if charsets == 0 {
		charsets = 26
	}

	analysis.Entropy = float64(len(password)) * math.Log2(float64(charsets))

	lower := strings.ToLower(password)
	if strings.HasSuffix(lower, "123") || strings.HasSuffix(lower, "!") {
		analysis.Patterns = append(analysis.Patterns, "common_suffix")
	}
	seasons := []string{"spring", "summer", "fall", "winter", "autumn"}
	for _, s := range seasons {
		if strings.Contains(lower, s) {
			analysis.Patterns = append(analysis.Patterns, "season_based")
			break
		}
	}
	months := []string{"january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"}
	for _, m := range months {
		if strings.Contains(lower, m) {
			analysis.Patterns = append(analysis.Patterns, "month_based")
			break
		}
	}
	for _, re := range []string{"2023", "2024", "2025", "2026"} {
		if strings.Contains(password, re) {
			analysis.Patterns = append(analysis.Patterns, "year_based")
			break
		}
	}

	for _, common := range e.common {
		if strings.EqualFold(password, common) {
			analysis.IsCommon = true
			break
		}
	}

	switch {
	case analysis.IsCommon || analysis.Entropy < 20:
		analysis.Strength = "very_weak"
		analysis.EstCrackTime = "< 1 second"
	case analysis.Entropy < 35:
		analysis.Strength = "weak"
		analysis.EstCrackTime = "< 1 hour"
	case analysis.Entropy < 50:
		analysis.Strength = "moderate"
		analysis.EstCrackTime = "~ days"
	case analysis.Entropy < 70:
		analysis.Strength = "strong"
		analysis.EstCrackTime = "~ years"
	default:
		analysis.Strength = "very_strong"
		analysis.EstCrackTime = "centuries+"
	}

	return analysis
}

func (e *CredentialEngine) RecommendAttack() []AttackRecommendation {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var recs []AttackRecommendation
	priority := 1

	hasNTLM := false
	hasTGT := false
	hasTGS := false
	hasCert := false
	hasPlaintext := false

	for _, cred := range e.store {
		switch cred.Type {
		case CredNTLM, CredSAM:
			hasNTLM = true
		case CredKerbTGT:
			hasTGT = true
		case CredKerbTGS:
			hasTGS = true
		case CredCertificate:
			hasCert = true
		case CredPlaintext:
			hasPlaintext = true
		}
	}

	if hasNTLM {
		recs = append(recs, AttackRecommendation{
			Technique: "Pass-the-Hash", Description: "Use NTLM hash for lateral movement without cracking",
			Priority: priority, MITRE: "T1550.002", Difficulty: "easy",
		})
		priority++
		recs = append(recs, AttackRecommendation{
			Technique: "NTLM Relay", Description: "Relay NTLM authentication to other services",
			Priority: priority, MITRE: "T1557.001", Difficulty: "medium",
		})
		priority++
	}

	if hasTGT {
		recs = append(recs, AttackRecommendation{
			Technique: "Pass-the-Ticket", Description: "Use stolen TGT for Kerberos authentication",
			Priority: priority, MITRE: "T1550.003", Difficulty: "easy",
		})
		priority++
	}

	if hasTGS {
		recs = append(recs, AttackRecommendation{
			Technique: "Kerberoast Crack", Description: "Crack TGS tickets offline for service account passwords",
			Priority: priority, MITRE: "T1558.003", Difficulty: "medium",
		})
		priority++
	}

	if hasCert {
		recs = append(recs, AttackRecommendation{
			Technique: "Pass-the-Certificate", Description: "Use certificate for Kerberos PKINIT authentication",
			Priority: priority, MITRE: "T1649", Difficulty: "medium",
		})
		priority++
	}

	if hasPlaintext {
		recs = append(recs, AttackRecommendation{
			Technique: "Password Spray", Description: "Test recovered passwords against other accounts",
			Priority: priority, MITRE: "T1110.003", Difficulty: "easy",
		})
		priority++
		recs = append(recs, AttackRecommendation{
			Technique: "Overpass-the-Hash", Description: "Use plaintext password to request TGT for Kerberos auth",
			Priority: priority, MITRE: "T1550.002", Difficulty: "easy",
		})
		priority++
	}

	recs = append(recs, AttackRecommendation{
		Technique: "Shadow Credentials", Description: "Add shadow credentials to target for certificate-based auth",
		Priority: priority, MITRE: "T1098", Difficulty: "medium",
	})

	sort.Slice(recs, func(i, j int) bool { return recs[i].Priority < recs[j].Priority })
	return recs
}

func (e *CredentialEngine) GetStats() *Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()

	stats := &Stats{
		TotalCredentials: len(e.store),
		ByType:           make(map[string]int),
		ByDomain:         make(map[string]int),
	}

	users := make(map[string]bool)
	hashCount := make(map[string]int)

	for _, cred := range e.store {
		stats.ByType[string(cred.Type)]++
		if cred.Domain != "" {
			stats.ByDomain[cred.Domain]++
		}
		if cred.Cracked {
			stats.Cracked++
		}
		users[cred.Username] = true
		if cred.Value != "" {
			hashCount[cred.Value]++
		}
	}

	stats.UniqueUsers = len(users)
	for _, count := range hashCount {
		if count > 1 {
			stats.PasswordReuse += count
		}
	}
	return stats
}

func (e *CredentialEngine) parseSecretsDump(line string) *Credential {
	// Format: DOMAIN\user:RID:lmhash:nthash:::
	parts := strings.Split(line, ":")
	if len(parts) < 4 {
		return nil
	}
	userParts := strings.SplitN(parts[0], "\\", 2)
	domain := ""
	username := parts[0]
	if len(userParts) == 2 {
		domain = userParts[0]
		username = userParts[1]
	}
	return &Credential{
		ID: credID(), Username: username, Domain: domain,
		Type: CredNTLM, Value: parts[3], Timestamp: time.Now(),
	}
}

func (e *CredentialEngine) parseMimikatz(line string) *Credential {
	line = strings.TrimSpace(line)
	if strings.Contains(line, "Username") && strings.Contains(line, ":") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			return &Credential{
				ID: credID(), Username: strings.TrimSpace(parts[1]),
				Type: CredPlaintext, Timestamp: time.Now(),
			}
		}
	}
	if strings.Contains(line, "NTLM") && strings.Contains(line, ":") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			return &Credential{
				ID: credID(), Value: strings.TrimSpace(parts[1]),
				Type: CredNTLM, Timestamp: time.Now(),
			}
		}
	}
	return nil
}

func (e *CredentialEngine) parseLaZagne(line string) *Credential {
	if strings.Contains(line, "Password:") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			return &Credential{
				ID: credID(), Value: strings.TrimSpace(parts[1]),
				Type: CredPlaintext, Source: "lazagne", Timestamp: time.Now(),
			}
		}
	}
	return nil
}

func (e *CredentialEngine) parseNTLM(line string) *Credential {
	parts := strings.Split(line, ":")
	if len(parts) >= 2 {
		return &Credential{
			ID: credID(), Username: parts[0], Value: parts[len(parts)-1],
			Type: CredNTLM, Timestamp: time.Now(),
		}
	}
	return nil
}

func (e *CredentialEngine) parseGeneric(line string) *Credential {
	if strings.Contains(line, ":") {
		parts := strings.SplitN(line, ":", 2)
		return &Credential{
			ID: credID(), Username: strings.TrimSpace(parts[0]),
			Value: strings.TrimSpace(parts[1]), Type: CredPlaintext,
			Timestamp: time.Now(),
		}
	}
	return nil
}

func (e *CredentialEngine) generateSprayPasswords(domain string) []string {
	passwords := []string{
		"Password1", "Password123", "Welcome1", "Welcome123",
		"Changeme1", "Company123", "Summer2025!", "Winter2025!",
		"Spring2025!", "Fall2025!", "P@ssw0rd", "P@ssw0rd1",
		"Admin123!", "Qwerty123!", "Letmein1!",
	}
	if domain != "" {
		short := strings.Split(domain, ".")[0]
		passwords = append(passwords,
			short+"123", short+"1!", short+"2025",
			strings.Title(short)+"123!", strings.Title(short)+"1",
		)
	}
	return passwords
}

func (e *CredentialEngine) loadCommonPasswords() {
	e.common = []string{
		"password", "123456", "12345678", "qwerty", "abc123",
		"monkey", "1234567", "letmein", "trustno1", "dragon",
		"baseball", "iloveyou", "master", "sunshine", "ashley",
		"bailey", "shadow", "123123", "654321", "superman",
		"qazwsx", "michael", "football", "password1", "password123",
		"welcome", "welcome1", "admin", "login", "changeme",
	}
}

func mapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func credID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "cr_" + hex.EncodeToString(b)
}
