package stealth

import (
	"net"
	"strings"
)

// HoneypotIndicator represents a detected honeypot signal.
type HoneypotIndicator struct {
	Type       string  `json:"type"`
	Detail     string  `json:"detail"`
	Confidence float64 `json:"confidence"`
}

// HoneypotResult holds the analysis result.
type HoneypotResult struct {
	IsLikelyHoneypot bool                `json:"is_likely_honeypot"`
	Score            float64             `json:"score"`
	Indicators       []HoneypotIndicator `json:"indicators"`
	Recommendation   string              `json:"recommendation"`
}

// DetectHoneypot analyzes response headers, behavior patterns, and network
// characteristics to identify potential honeypots, decoys, and canary tokens.
func DetectHoneypot(headers map[string]string, body string, host string, openPorts []int) HoneypotResult {
	var indicators []HoneypotIndicator
	score := 0.0

	// 1. Check for known honeypot server signatures
	if server, ok := headers["server"]; ok {
		lower := strings.ToLower(server)
		honeypotServers := map[string]string{
			"cowrie":        "Cowrie SSH/Telnet honeypot",
			"kippo":         "Kippo SSH honeypot",
			"dionaea":       "Dionaea malware honeypot",
			"glastopf":      "Glastopf web honeypot",
			"conpot":        "Conpot ICS/SCADA honeypot",
			"honeyd":        "Honeyd virtual honeypot",
			"artillery":     "Artillery honeypot",
			"opencanary":    "OpenCanary honeypot",
			"honeytrap":     "HoneyTrap honeypot",
			"elastichoney":  "ElasticHoney Elasticsearch honeypot",
			"wordpot":       "Wordpot WordPress honeypot",
			"shockpot":      "Shockpot Shellshock honeypot",
			"thinkphp_scan": "ThinkPHP honeypot",
		}
		for sig, desc := range honeypotServers {
			if strings.Contains(lower, sig) {
				indicators = append(indicators, HoneypotIndicator{
					Type: "server_signature", Detail: desc, Confidence: 0.95,
				})
				score += 0.95
			}
		}
	}

	// 2. Too many open ports — real systems don't expose everything
	if len(openPorts) > 20 {
		indicators = append(indicators, HoneypotIndicator{
			Type: "excessive_ports", Detail: "More than 20 open ports — typical of honeypots that emulate multiple services",
			Confidence: 0.7,
		})
		score += 0.7
	}

	// 3. Unusual port combinations — SSH + SCADA + SMTP + RDP on same host
	portCategories := categorizePorts(openPorts)
	if portCategories >= 4 {
		indicators = append(indicators, HoneypotIndicator{
			Type: "port_diversity", Detail: "Services from 4+ categories on one host (web, mail, database, industrial, remote access)",
			Confidence: 0.6,
		})
		score += 0.6
	}

	// 4. Check for canary token indicators in body
	canaryPatterns := []string{
		"canarytokens.com", "canary.tools", "thinkst.com",
		"DNS_CANARY", "WEB_CANARY", "CLONED_SITE",
		"<img src=\"http://canarytokens", "token.canarytokens",
	}
	for _, pattern := range canaryPatterns {
		if strings.Contains(strings.ToLower(body), strings.ToLower(pattern)) {
			indicators = append(indicators, HoneypotIndicator{
				Type: "canary_token", Detail: "Canary token detected: " + pattern,
				Confidence: 0.9,
			})
			score += 0.9
		}
	}

	// 5. Fake credentials that work too easily
	if strings.Contains(body, "admin:admin") || strings.Contains(body, "root:root") ||
		strings.Contains(body, "test:test") {
		indicators = append(indicators, HoneypotIndicator{
			Type: "weak_creds_accepted", Detail: "Default credentials accepted without resistance — potential honeypot",
			Confidence: 0.5,
		})
		score += 0.5
	}

	// 6. Check for tarpit behavior indicators in headers
	if _, ok := headers["x-honeypot"]; ok {
		indicators = append(indicators, HoneypotIndicator{
			Type: "explicit_header", Detail: "X-Honeypot header present",
			Confidence: 1.0,
		})
		score += 1.0
	}

	// 7. DNS-based detection: PTR record with honeypot-related names
	if host != "" {
		names, err := net.LookupAddr(host)
		if err == nil {
			for _, name := range names {
				lower := strings.ToLower(name)
				if strings.Contains(lower, "honeypot") || strings.Contains(lower, "honey") ||
					strings.Contains(lower, "decoy") || strings.Contains(lower, "canary") ||
					strings.Contains(lower, "tarpit") || strings.Contains(lower, "sandbox") {
					indicators = append(indicators, HoneypotIndicator{
						Type: "dns_ptr", Detail: "PTR record suggests honeypot: " + name,
						Confidence: 0.8,
					})
					score += 0.8
				}
			}
		}
	}

	// 8. Known deception platform signatures in HTML/JS
	deceptionPlatforms := map[string]string{
		"attivo":          "Attivo Networks deception",
		"trapx":           "TrapX Security deception",
		"illusive":        "Illusive Networks deception",
		"cymmetria":       "Cymmetria MazeRunner deception",
		"smokescreen":     "Smokescreen deception",
		"acalvio":         "Acalvio deception",
		"labyrinth":       "Labyrinth deception",
		"zscaler_deception": "Zscaler deception",
	}
	bodyLower := strings.ToLower(body)
	for sig, desc := range deceptionPlatforms {
		if strings.Contains(bodyLower, sig) {
			indicators = append(indicators, HoneypotIndicator{
				Type: "deception_platform", Detail: desc, Confidence: 0.85,
			})
			score += 0.85
		}
	}

	isLikely := score >= 1.5
	recommendation := "Target appears legitimate — proceed with testing."
	if score >= 2.0 {
		recommendation = "HIGH probability of honeypot/decoy. Avoid interaction to prevent detection. Consider pivoting to other targets."
	} else if score >= 1.0 {
		recommendation = "Moderate honeypot indicators detected. Proceed with caution, use passive techniques only, verify target legitimacy."
	} else if score >= 0.5 {
		recommendation = "Minor honeypot indicators. Likely legitimate but verify before aggressive testing."
	}

	return HoneypotResult{
		IsLikelyHoneypot: isLikely,
		Score:            score,
		Indicators:       indicators,
		Recommendation:   recommendation,
	}
}

// categorizePorts counts how many distinct service categories are represented.
func categorizePorts(ports []int) int {
	categories := make(map[string]bool)
	for _, p := range ports {
		switch {
		case p == 80 || p == 443 || p == 8080 || p == 8443:
			categories["web"] = true
		case p == 22 || p == 23:
			categories["remote_access_ssh"] = true
		case p == 3389 || p == 5900:
			categories["remote_access_rdp"] = true
		case p == 25 || p == 587 || p == 993 || p == 110:
			categories["mail"] = true
		case p == 3306 || p == 5432 || p == 1433 || p == 27017 || p == 6379:
			categories["database"] = true
		case p == 21 || p == 69:
			categories["file_transfer"] = true
		case p == 161 || p == 162:
			categories["snmp"] = true
		case p == 502 || p == 102 || p == 44818 || p == 47808 || p == 20000:
			categories["industrial"] = true
		case p == 53:
			categories["dns"] = true
		case p == 389 || p == 636 || p == 88:
			categories["directory"] = true
		}
	}
	return len(categories)
}
