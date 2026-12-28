package planner

type TemplateStep struct {
	Phase       Phase     `json:"phase"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Tools       []ToolRef `json:"tools"`
}

type Template struct {
	EngagementType EngagementType `json:"engagement_type"`
	Name           string         `json:"name"`
	Description    string         `json:"description"`
	Steps          []TemplateStep `json:"steps"`
}

var templates = map[EngagementType]*Template{
	EngagementNetwork: {
		EngagementType: EngagementNetwork,
		Name:           "Network Infrastructure",
		Description:    "Full network infrastructure penetration test",
		Steps: []TemplateStep{
			{Phase: PhaseReconnaissance, Name: "Host Discovery", Description: "Discover live hosts via ICMP, ARP, TCP", Tools: []ToolRef{{Name: "nmap", Command: "nmap -sn"}}},
			{Phase: PhaseReconnaissance, Name: "Port Scan", Description: "Full TCP/UDP port enumeration", Tools: []ToolRef{{Name: "nmap", Command: "nmap -sS -sV -sC -p-"}, {Name: "masscan"}}},
			{Phase: PhaseReconnaissance, Name: "Service Enumeration", Description: "Identify services, versions, OS fingerprinting", Tools: []ToolRef{{Name: "nmap", Command: "nmap -A"}}},
			{Phase: PhaseReconnaissance, Name: "SNMP Enumeration", Description: "SNMP community string brute force and walk", Tools: []ToolRef{{Name: "snmpwalk"}, {Name: "onesixtyone"}}},
			{Phase: PhaseWeaponization, Name: "Vulnerability Analysis", Description: "Match services against CVE databases", Tools: []ToolRef{{Name: "searchsploit"}, {Name: "nmap", Command: "nmap --script vuln"}}},
			{Phase: PhaseWeaponization, Name: "Exploit Selection", Description: "Choose exploits based on service versions", Tools: []ToolRef{{Name: "metasploit"}, {Name: "searchsploit"}}},
			{Phase: PhaseDelivery, Name: "Credential Testing", Description: "Test default and weak credentials", Tools: []ToolRef{{Name: "hydra"}, {Name: "crackmapexec"}}},
			{Phase: PhaseExploitation, Name: "Service Exploitation", Description: "Exploit vulnerable services", Tools: []ToolRef{{Name: "metasploit"}, {Name: "custom_exploit"}}},
			{Phase: PhaseExploitation, Name: "Routing & Pivoting", Description: "Set up pivots through compromised hosts", Tools: []ToolRef{{Name: "chisel"}, {Name: "ligolo"}, {Name: "ssh_tunnel"}}},
			{Phase: PhaseInstallation, Name: "Persistence Setup", Description: "Establish persistent access", Tools: []ToolRef{{Name: "ssh_key"}, {Name: "cron_backdoor"}}},
			{Phase: PhaseC2, Name: "C2 Channel", Description: "Establish command and control", Tools: []ToolRef{{Name: "sliver"}, {Name: "cobalt_strike"}}},
			{Phase: PhaseActions, Name: "Internal Enumeration", Description: "Enumerate internal network from pivot", Tools: []ToolRef{{Name: "nmap"}, {Name: "crackmapexec"}}},
			{Phase: PhaseActions, Name: "Data Exfiltration", Description: "Extract sensitive data", Tools: []ToolRef{{Name: "custom_exfil"}}},
			{Phase: PhaseCleanup, Name: "Artifact Removal", Description: "Remove tools, logs, artifacts", Tools: []ToolRef{{Name: "cleanup_script"}}},
		},
	},
	EngagementWeb: {
		EngagementType: EngagementWeb,
		Name:           "Web Application",
		Description:    "Comprehensive web application penetration test",
		Steps: []TemplateStep{
			{Phase: PhaseReconnaissance, Name: "Subdomain Enumeration", Description: "Discover subdomains and vhosts", Tools: []ToolRef{{Name: "subfinder"}, {Name: "amass"}}},
			{Phase: PhaseReconnaissance, Name: "Directory Fuzzing", Description: "Discover hidden paths and files", Tools: []ToolRef{{Name: "ffuf"}, {Name: "gobuster"}}},
			{Phase: PhaseReconnaissance, Name: "Technology Fingerprint", Description: "Identify web stack and WAF", Tools: []ToolRef{{Name: "whatweb"}, {Name: "wappalyzer"}}},
			{Phase: PhaseReconnaissance, Name: "Spider & Crawl", Description: "Map all endpoints and parameters", Tools: []ToolRef{{Name: "playwright", WorkerType: "web_scanner"}, {Name: "katana"}}},
			{Phase: PhaseWeaponization, Name: "Vulnerability Scan", Description: "Automated vulnerability scanning", Tools: []ToolRef{{Name: "nuclei"}, {Name: "nikto"}}},
			{Phase: PhaseWeaponization, Name: "Parameter Analysis", Description: "Analyze input parameters for injection points", Tools: []ToolRef{{Name: "arjun"}, {Name: "paramspider"}}},
			{Phase: PhaseExploitation, Name: "SQL Injection", Description: "Test and exploit SQLi vulnerabilities", Tools: []ToolRef{{Name: "sqlmap"}}},
			{Phase: PhaseExploitation, Name: "XSS Testing", Description: "Test for reflected/stored/DOM XSS", Tools: []ToolRef{{Name: "dalfox"}, {Name: "playwright"}}},
			{Phase: PhaseExploitation, Name: "Auth Bypass", Description: "Test authentication mechanisms", Tools: []ToolRef{{Name: "custom_auth"}, {Name: "burp"}}},
			{Phase: PhaseExploitation, Name: "SSRF/SSTI", Description: "Server-side request forgery and template injection", Tools: []ToolRef{{Name: "ssrfmap"}, {Name: "tplmap"}}},
			{Phase: PhaseActions, Name: "Post-Auth Enum", Description: "Enumerate app internals after auth bypass", Tools: []ToolRef{{Name: "playwright"}}},
			{Phase: PhaseCleanup, Name: "Report Findings", Description: "Document all findings with evidence", Tools: []ToolRef{{Name: "report_gen"}}},
		},
	},
	EngagementAPI: {
		EngagementType: EngagementAPI,
		Name:           "API Testing",
		Description:    "REST/GraphQL/gRPC API penetration test",
		Steps: []TemplateStep{
			{Phase: PhaseReconnaissance, Name: "API Discovery", Description: "Find API endpoints, OpenAPI/Swagger docs", Tools: []ToolRef{{Name: "kiterunner"}, {Name: "ffuf"}}},
			{Phase: PhaseReconnaissance, Name: "Schema Analysis", Description: "Parse API schemas and data models", Tools: []ToolRef{{Name: "openapi_parser"}}},
			{Phase: PhaseWeaponization, Name: "Auth Analysis", Description: "Analyze JWT, OAuth, API key patterns", Tools: []ToolRef{{Name: "jwt_tool"}, {Name: "oauth_tester"}}},
			{Phase: PhaseExploitation, Name: "BOLA/IDOR", Description: "Test broken object level authorization", Tools: []ToolRef{{Name: "autorize"}, {Name: "custom_idor"}}},
			{Phase: PhaseExploitation, Name: "Injection Testing", Description: "Test all injection types on API params", Tools: []ToolRef{{Name: "sqlmap"}, {Name: "nosqlmap"}}},
			{Phase: PhaseExploitation, Name: "Rate Limit Bypass", Description: "Test rate limiting and abuse", Tools: []ToolRef{{Name: "custom_ratelimit"}}},
			{Phase: PhaseExploitation, Name: "Mass Assignment", Description: "Test for mass assignment vulnerabilities", Tools: []ToolRef{{Name: "custom_mass_assign"}}},
			{Phase: PhaseActions, Name: "Data Extraction", Description: "Extract sensitive data via API", Tools: []ToolRef{{Name: "custom_extract"}}},
			{Phase: PhaseCleanup, Name: "Cleanup & Report", Description: "Remove test data and report", Tools: []ToolRef{{Name: "report_gen"}}},
		},
	},
	EngagementMobile: {
		EngagementType: EngagementMobile,
		Name:           "Mobile Application",
		Description:    "Android/iOS mobile app penetration test",
		Steps: []TemplateStep{
			{Phase: PhaseReconnaissance, Name: "Static Analysis", Description: "Decompile and analyze app binary", Tools: []ToolRef{{Name: "mobsf"}, {Name: "radare2", Command: "r2 -A"}, {Name: "jadx"}}},
			{Phase: PhaseReconnaissance, Name: "Network Analysis", Description: "Map API calls and endpoints", Tools: []ToolRef{{Name: "mitmproxy"}, {Name: "frida", Command: "ssl_pinning_bypass"}}},
			{Phase: PhaseReconnaissance, Name: "Storage Analysis", Description: "Check local storage, shared prefs, keychain", Tools: []ToolRef{{Name: "adb", Command: "adb shell"}, {Name: "frida", Command: "filesystem_monitor"}}},
			{Phase: PhaseWeaponization, Name: "Hook Injection", Description: "Inject Frida hooks for runtime analysis", Tools: []ToolRef{{Name: "frida", Command: "spawn_inject"}, {Name: "objection"}}},
			{Phase: PhaseExploitation, Name: "SSL Pinning Bypass", Description: "Bypass certificate pinning", Tools: []ToolRef{{Name: "frida", Command: "ssl_pinning_bypass"}}},
			{Phase: PhaseExploitation, Name: "Root/Jailbreak Bypass", Description: "Bypass detection mechanisms", Tools: []ToolRef{{Name: "frida", Command: "root_detection_bypass"}}},
			{Phase: PhaseExploitation, Name: "API Exploitation", Description: "Exploit backend API vulnerabilities", Tools: []ToolRef{{Name: "sqlmap"}, {Name: "custom_api"}}},
			{Phase: PhaseExploitation, Name: "Binary Exploitation", Description: "Exploit binary vulnerabilities", Tools: []ToolRef{{Name: "radare2"}, {Name: "frida", Command: "memory_dump"}}},
			{Phase: PhaseActions, Name: "Data Extraction", Description: "Extract sensitive app data", Tools: []ToolRef{{Name: "adb", Command: "adb pull"}, {Name: "frida"}}},
			{Phase: PhaseCleanup, Name: "Cleanup & Report", Description: "Remove hooks, report findings", Tools: []ToolRef{{Name: "report_gen"}}},
		},
	},
	EngagementCloud: {
		EngagementType: EngagementCloud,
		Name:           "Cloud Infrastructure",
		Description:    "AWS/Azure/GCP cloud penetration test",
		Steps: []TemplateStep{
			{Phase: PhaseReconnaissance, Name: "Cloud Enumeration", Description: "Enumerate cloud resources and permissions", Tools: []ToolRef{{Name: "pacu"}, {Name: "azurehound"}, {Name: "gcp_enum"}}},
			{Phase: PhaseReconnaissance, Name: "Bucket/Blob Discovery", Description: "Find exposed storage", Tools: []ToolRef{{Name: "cloud_enum"}, {Name: "s3scanner"}}},
			{Phase: PhaseWeaponization, Name: "IAM Analysis", Description: "Analyze identity and access management", Tools: []ToolRef{{Name: "pmapper"}, {Name: "cloudsplaining"}}},
			{Phase: PhaseExploitation, Name: "Privilege Escalation", Description: "Escalate cloud permissions", Tools: []ToolRef{{Name: "pacu"}, {Name: "azurehound"}}},
			{Phase: PhaseExploitation, Name: "Metadata Exploitation", Description: "Exploit instance metadata services", Tools: []ToolRef{{Name: "ssrf_imds"}, {Name: "custom_metadata"}}},
			{Phase: PhaseActions, Name: "Lateral Movement", Description: "Move between cloud services", Tools: []ToolRef{{Name: "pacu"}, {Name: "custom_lateral"}}},
			{Phase: PhaseCleanup, Name: "Cleanup & Report", Description: "Remove artifacts, report findings", Tools: []ToolRef{{Name: "report_gen"}}},
		},
	},
	EngagementAD: {
		EngagementType: EngagementAD,
		Name:           "Active Directory",
		Description:    "Active Directory domain compromise",
		Steps: []TemplateStep{
			{Phase: PhaseReconnaissance, Name: "AD Enumeration", Description: "Enumerate domain objects", Tools: []ToolRef{{Name: "bloodhound"}, {Name: "ldapdomaindump"}}},
			{Phase: PhaseReconnaissance, Name: "SPNs & Kerberoast", Description: "Find kerberoastable accounts", Tools: []ToolRef{{Name: "impacket", Command: "GetUserSPNs.py"}}},
			{Phase: PhaseWeaponization, Name: "Password Attacks", Description: "Spray, crack, relay", Tools: []ToolRef{{Name: "crackmapexec"}, {Name: "hashcat"}, {Name: "responder"}}},
			{Phase: PhaseExploitation, Name: "Credential Relay", Description: "NTLM/Kerberos relay attacks", Tools: []ToolRef{{Name: "impacket", Command: "ntlmrelayx.py"}, {Name: "mitm6"}}},
			{Phase: PhaseExploitation, Name: "Delegation Abuse", Description: "Exploit constrained/unconstrained delegation", Tools: []ToolRef{{Name: "impacket"}, {Name: "rubeus"}}},
			{Phase: PhaseInstallation, Name: "Golden/Silver Ticket", Description: "Forge Kerberos tickets", Tools: []ToolRef{{Name: "impacket", Command: "ticketer.py"}, {Name: "mimikatz"}}},
			{Phase: PhaseC2, Name: "Domain Persistence", Description: "Establish domain-level persistence", Tools: []ToolRef{{Name: "dcsync"}, {Name: "skeleton_key"}}},
			{Phase: PhaseActions, Name: "Domain Admin", Description: "Achieve domain admin and extract secrets", Tools: []ToolRef{{Name: "impacket", Command: "secretsdump.py"}, {Name: "crackmapexec"}}},
			{Phase: PhaseCleanup, Name: "Cleanup", Description: "Remove artifacts and logs", Tools: []ToolRef{{Name: "cleanup_script"}}},
		},
	},
	EngagementFull: {
		EngagementType: EngagementFull,
		Name:           "Full Engagement",
		Description:    "Complete red team engagement across all vectors",
		Steps: []TemplateStep{
			{Phase: PhaseReconnaissance, Name: "OSINT", Description: "Open source intelligence gathering", Tools: []ToolRef{{Name: "theHarvester"}, {Name: "recon-ng"}}},
			{Phase: PhaseReconnaissance, Name: "Network Recon", Description: "External network reconnaissance", Tools: []ToolRef{{Name: "nmap"}, {Name: "masscan"}}},
			{Phase: PhaseReconnaissance, Name: "Web Recon", Description: "Web asset discovery", Tools: []ToolRef{{Name: "subfinder"}, {Name: "httpx"}}},
			{Phase: PhaseReconnaissance, Name: "Cloud Recon", Description: "Cloud infrastructure discovery", Tools: []ToolRef{{Name: "cloud_enum"}}},
			{Phase: PhaseWeaponization, Name: "Attack Planning", Description: "Multi-vector attack planning", Tools: []ToolRef{{Name: "ai_planner", WorkerType: "planner"}}},
			{Phase: PhaseDelivery, Name: "Phishing Campaign", Description: "Social engineering delivery", Tools: []ToolRef{{Name: "gophish"}, {Name: "evilginx2"}}},
			{Phase: PhaseDelivery, Name: "External Exploitation", Description: "Exploit external-facing services", Tools: []ToolRef{{Name: "metasploit"}, {Name: "nuclei"}}},
			{Phase: PhaseExploitation, Name: "Initial Access", Description: "Gain first foothold", Tools: []ToolRef{{Name: "custom_exploit"}}},
			{Phase: PhaseInstallation, Name: "Implant Deployment", Description: "Deploy C2 implant", Tools: []ToolRef{{Name: "sliver"}, {Name: "cobalt_strike"}}},
			{Phase: PhaseC2, Name: "C2 Operations", Description: "Command and control operations", Tools: []ToolRef{{Name: "sliver"}, {Name: "havoc"}}},
			{Phase: PhaseActions, Name: "Lateral Movement", Description: "Move through the network", Tools: []ToolRef{{Name: "crackmapexec"}, {Name: "impacket"}}},
			{Phase: PhaseActions, Name: "Privilege Escalation", Description: "Escalate to domain admin", Tools: []ToolRef{{Name: "bloodhound"}, {Name: "rubeus"}}},
			{Phase: PhaseActions, Name: "Objective Completion", Description: "Complete engagement objectives", Tools: []ToolRef{{Name: "custom_objective"}}},
			{Phase: PhaseCleanup, Name: "Full Cleanup", Description: "Complete artifact removal", Tools: []ToolRef{{Name: "cleanup_script"}}},
		},
	},
}

func GetTemplate(engType EngagementType) *Template {
	if t, ok := templates[engType]; ok {
		return t
	}
	return nil
}

func AllTemplates() []*Template {
	out := make([]*Template, 0, len(templates))
	for _, t := range templates {
		out = append(out, t)
	}
	return out
}

func TemplateNames() []string {
	names := make([]string, 0, len(templates))
	for _, t := range templates {
		names = append(names, t.Name)
	}
	return names
}
