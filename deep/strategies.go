package deep

type Strategy struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	TargetType  string      `json:"target_type"`
	Rounds      []RoundPlan `json:"rounds"`
}

type RoundPlan struct {
	Round       int      `json:"round"`
	Focus       string   `json:"focus"`
	Techniques  []string `json:"techniques"`
	Tools       []string `json:"tools"`
	DependsOn   []string `json:"depends_on"`
	Description string   `json:"description"`
}

func WebAppStrategy() *Strategy {
	return &Strategy{
		Name:        "web_app_deep",
		Description: "Deep web application testing - 5 rounds from recon to exploitation",
		TargetType:  "web",
		Rounds: []RoundPlan{
			{Round: 1, Focus: "reconnaissance", Techniques: []string{"crawl", "tech_fingerprint", "endpoint_discovery", "parameter_discovery", "security_headers", "waf_detection"}, Tools: []string{"playwright", "http_toolkit", "waf_bypass"}, Description: "Map the attack surface: crawl, discover endpoints, identify technologies and WAF"},
			{Round: 2, Focus: "vulnerability_scanning", Techniques: []string{"xss_test", "sqli_test", "ssrf_test", "lfi_test", "cors_check", "open_redirect", "header_injection"}, Tools: []string{"nuclei", "http_toolkit", "playwright"}, DependsOn: []string{"info", "config"}, Description: "Test discovered endpoints for common vulnerabilities"},
			{Round: 3, Focus: "exploitation", Techniques: []string{"exploit_verify", "chain_vulns", "auth_bypass", "privilege_escalation", "data_extraction"}, Tools: []string{"sqlmap", "metasploit", "http_toolkit"}, DependsOn: []string{"vulnerability"}, Description: "Exploit confirmed vulnerabilities, chain findings for greater impact"},
			{Round: 4, Focus: "deep_dive", Techniques: []string{"business_logic", "race_condition", "jwt_abuse", "api_abuse", "file_upload_bypass", "deserialization"}, Tools: []string{"http_toolkit", "playwright", "frida"}, DependsOn: []string{"vulnerability", "credential"}, Description: "Test complex vulnerabilities that scanners miss"},
			{Round: 5, Focus: "cleanup_and_verify", Techniques: []string{"reverify_all", "false_positive_check", "impact_assessment", "report_generation"}, Tools: []string{"http_toolkit"}, DependsOn: []string{"vulnerability"}, Description: "Verify all findings, eliminate false positives, assess impact"},
		},
	}
}

func APIStrategy() *Strategy {
	return &Strategy{
		Name:        "api_deep",
		Description: "Deep API testing - 5 rounds from discovery to exploitation",
		TargetType:  "api",
		Rounds: []RoundPlan{
			{Round: 1, Focus: "api_discovery", Techniques: []string{"endpoint_enum", "method_enum", "parameter_fuzz", "auth_discovery", "rate_limit_check", "api_versioning"}, Tools: []string{"http_toolkit", "nuclei"}, Description: "Discover API endpoints, methods, parameters, authentication schemes"},
			{Round: 2, Focus: "auth_testing", Techniques: []string{"jwt_test", "oauth_test", "api_key_test", "session_test", "broken_auth", "idor"}, Tools: []string{"http_toolkit"}, DependsOn: []string{"info"}, Description: "Test authentication and authorization mechanisms"},
			{Round: 3, Focus: "injection_testing", Techniques: []string{"sqli", "nosqli", "graphql_injection", "command_injection", "ssrf", "xxe"}, Tools: []string{"sqlmap", "http_toolkit", "nuclei"}, DependsOn: []string{"info", "vulnerability"}, Description: "Test all injection points discovered in previous rounds"},
			{Round: 4, Focus: "business_logic", Techniques: []string{"mass_assignment", "race_condition", "rate_bypass", "privilege_escalation", "data_exposure"}, Tools: []string{"http_toolkit"}, DependsOn: []string{"vulnerability", "credential"}, Description: "Test business logic flaws unique to the API"},
			{Round: 5, Focus: "verification", Techniques: []string{"reverify", "false_positive_check", "impact_chain"}, Tools: []string{"http_toolkit"}, Description: "Verify all findings and assess chained impact"},
		},
	}
}

func NetworkStrategy() *Strategy {
	return &Strategy{
		Name:        "network_deep",
		Description: "Deep network infrastructure testing - 5 rounds",
		TargetType:  "network",
		Rounds: []RoundPlan{
			{Round: 1, Focus: "discovery", Techniques: []string{"host_discovery", "port_scan", "service_detection", "os_fingerprint", "honeypot_check"}, Tools: []string{"nmap", "masscan", "honeypot_detector"}, Description: "Discover hosts, services, and filter out honeypots/decoys"},
			{Round: 2, Focus: "enumeration", Techniques: []string{"smb_enum", "dns_enum", "snmp_enum", "ldap_enum", "nfs_enum", "service_version"}, Tools: []string{"nmap"}, DependsOn: []string{"info"}, Description: "Deep enumeration of discovered services"},
			{Round: 3, Focus: "vulnerability_assessment", Techniques: []string{"vuln_scan", "default_creds", "ssl_audit", "config_audit"}, Tools: []string{"nmap", "nuclei", "metasploit"}, DependsOn: []string{"info"}, Description: "Scan for known vulnerabilities and misconfigurations"},
			{Round: 4, Focus: "exploitation", Techniques: []string{"exploit_service", "credential_attack", "relay_attack", "pivot"}, Tools: []string{"metasploit", "crackmapexec"}, DependsOn: []string{"vulnerability", "credential"}, Description: "Exploit vulnerabilities and attempt lateral movement"},
			{Round: 5, Focus: "post_exploitation", Techniques: []string{"privilege_escalation", "persistence", "data_exfil_test", "cleanup"}, Tools: []string{"metasploit"}, DependsOn: []string{"credential", "vulnerability"}, Description: "Post-exploitation, privesc, verify full kill chain"},
		},
	}
}

func MobileStrategy() *Strategy {
	return &Strategy{
		Name:        "mobile_deep",
		Description: "Deep mobile application testing - 5 rounds",
		TargetType:  "mobile",
		Rounds: []RoundPlan{
			{Round: 1, Focus: "static_analysis", Techniques: []string{"decompile", "string_extraction", "api_key_search", "permission_audit", "binary_analysis"}, Tools: []string{"radare2", "mobsf", "ghidra"}, Description: "Static analysis: decompile, extract secrets, audit permissions"},
			{Round: 2, Focus: "dynamic_analysis", Techniques: []string{"ssl_pinning_bypass", "root_detection_bypass", "api_intercept", "function_hook"}, Tools: []string{"frida", "adb", "playwright"}, Description: "Dynamic analysis: hook functions, bypass protections, intercept traffic"},
			{Round: 3, Focus: "api_testing", Techniques: []string{"api_fuzz", "auth_test", "injection_test", "data_exposure"}, Tools: []string{"http_toolkit", "frida"}, DependsOn: []string{"info"}, Description: "Test discovered API endpoints from intercepted traffic"},
			{Round: 4, Focus: "data_security", Techniques: []string{"storage_audit", "keychain_dump", "clipboard_monitor", "backup_analysis", "log_analysis"}, Tools: []string{"frida", "adb"}, DependsOn: []string{"credential", "info"}, Description: "Test data storage, encryption, and leakage"},
			{Round: 5, Focus: "advanced", Techniques: []string{"binary_exploit", "native_hook", "crypto_analysis", "tamper_check"}, Tools: []string{"radare2", "frida", "ghidra"}, DependsOn: []string{"vulnerability"}, Description: "Advanced binary exploitation and crypto analysis"},
		},
	}
}

func ADStrategy() *Strategy {
	return &Strategy{
		Name:        "ad_deep",
		Description: "Deep Active Directory testing - 5 rounds",
		TargetType:  "ad",
		Rounds: []RoundPlan{
			{Round: 1, Focus: "ad_enumeration", Techniques: []string{"bloodhound_collection", "user_enum", "group_enum", "acl_enum", "gpo_enum", "trust_enum"}, Tools: []string{"bloodhound", "nmap"}, Description: "Enumerate AD structure: users, groups, ACLs, GPOs, trusts"},
			{Round: 2, Focus: "credential_attacks", Techniques: []string{"kerberoasting", "asreproasting", "password_spray", "ntlm_relay"}, Tools: []string{"crackmapexec", "metasploit"}, DependsOn: []string{"info"}, Description: "Attack authentication: Kerberos, NTLM, password attacks"},
			{Round: 3, Focus: "privilege_escalation", Techniques: []string{"acl_abuse", "delegation_abuse", "gpo_abuse", "certificate_abuse"}, Tools: []string{"bloodhound", "metasploit"}, DependsOn: []string{"credential"}, Description: "Escalate privileges through AD misconfigurations"},
			{Round: 4, Focus: "lateral_movement", Techniques: []string{"pass_the_hash", "pass_the_ticket", "psexec", "wmi_exec", "dcom_exec"}, Tools: []string{"crackmapexec", "metasploit"}, DependsOn: []string{"credential"}, Description: "Move laterally through the network"},
			{Round: 5, Focus: "domain_dominance", Techniques: []string{"dcsync", "golden_ticket", "silver_ticket", "skeleton_key", "shadow_credentials"}, Tools: []string{"metasploit", "crackmapexec"}, DependsOn: []string{"credential", "vulnerability"}, Description: "Achieve domain dominance and test persistence"},
		},
	}
}

func CloudStrategy() *Strategy {
	return &Strategy{
		Name:        "cloud_deep",
		Description: "Deep cloud environment testing (AWS/Azure/GCP) - 5 rounds",
		TargetType:  "cloud",
		Rounds: []RoundPlan{
			{Round: 1, Focus: "cloud_recon", Techniques: []string{"bucket_enum", "storage_enum", "subdomain_takeover", "metadata_service", "api_gateway_enum"}, Tools: []string{"nuclei", "http_toolkit"}, Description: "Cloud-specific reconnaissance: storage, metadata, APIs"},
			{Round: 2, Focus: "iam_testing", Techniques: []string{"iam_enum", "role_assumption", "policy_analysis", "privilege_escalation"}, Tools: []string{"http_toolkit"}, DependsOn: []string{"credential", "info"}, Description: "Test IAM policies, roles, and permissions"},
			{Round: 3, Focus: "service_exploitation", Techniques: []string{"lambda_abuse", "serverless_injection", "container_escape", "ssrf_to_metadata"}, Tools: []string{"http_toolkit", "nuclei"}, DependsOn: []string{"vulnerability"}, Description: "Exploit cloud-specific services and configurations"},
			{Round: 4, Focus: "data_access", Techniques: []string{"database_access", "secret_extraction", "log_analysis", "snapshot_access"}, Tools: []string{"http_toolkit"}, DependsOn: []string{"credential"}, Description: "Access and exfiltrate data from cloud resources"},
			{Round: 5, Focus: "persistence", Techniques: []string{"backdoor_lambda", "iam_persistence", "cross_account", "cleanup"}, Tools: []string{"http_toolkit"}, DependsOn: []string{"credential", "vulnerability"}, Description: "Test persistence mechanisms and cleanup"},
		},
	}
}

func GetStrategy(targetType string) *Strategy {
	strategies := map[string]func() *Strategy{
		"web":     WebAppStrategy,
		"api":     APIStrategy,
		"network": NetworkStrategy,
		"mobile":  MobileStrategy,
		"ad":      ADStrategy,
		"cloud":   CloudStrategy,
	}
	if fn, ok := strategies[targetType]; ok {
		return fn()
	}
	return WebAppStrategy()
}

func ListStrategies() []*Strategy {
	return []*Strategy{
		WebAppStrategy(),
		APIStrategy(),
		NetworkStrategy(),
		MobileStrategy(),
		ADStrategy(),
		CloudStrategy(),
	}
}
