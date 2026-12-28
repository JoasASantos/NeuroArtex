---
name: finding-protocol
description: "Finding validation protocol — canonical schema, evidence requirements, severity classification, false positive elimination, verification methodology."
allowed-tools: Bash Read Write
metadata:
  subdomain: finding-protocol
  when_to_use: "finding validation, evidence, severity, false positive, verification, report finding, vulnerability confirmation, proof of concept"
  tags: finding, validation, evidence, severity, false-positive, verification, poc
  mitre_attack: ""
---

# Finding Validation Protocol

Every finding must be validated before reporting. This protocol ensures findings are real, properly evidenced, correctly classified, and deduplicated.

## 1. Canonical Finding Schema

Every finding must include ALL of the following fields:

```yaml
finding:
  id: "FIND-001"
  title: "SQL Injection in Login Form"
  severity: "High"
  cvss_score: 8.6
  cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"
  
  target:
    host: "app.example.com"
    port: 443
    path: "/api/v1/login"
    parameter: "username"
  
  description: |
    The login endpoint is vulnerable to SQL injection via the username
    parameter. An attacker can extract database contents including
    user credentials and session tokens.
  
  evidence:
    request: |
      POST /api/v1/login HTTP/1.1
      Host: app.example.com
      Content-Type: application/json
      
      {"username":"admin' OR '1'='1","password":"test"}
    response: |
      HTTP/1.1 200 OK
      {"status":"success","user":"admin","token":"eyJ..."}
    screenshot: "evidence/FIND-001-sqli-login.png"
    poc_script: "evidence/FIND-001-poc.py"
  
  reproduction_steps:
    - "Navigate to https://app.example.com/login"
    - "Enter payload: admin' OR '1'='1"
    - "Observe successful authentication bypass"
  
  impact: |
    Authentication bypass, full database access, credential theft.
    Affects all user accounts. No authentication required.
  
  remediation:
    short_term: "Use parameterized queries for all database operations"
    long_term: "Implement WAF rules, input validation, prepared statements"
    references:
      - "https://owasp.org/www-community/attacks/SQL_Injection"
  
  verification:
    baseline_tested: true
    negative_control: true
    false_positive_check: true
    verified_by: "automated"
    verified_at: "2024-01-15T10:30:00Z"
  
  metadata:
    discovered_at: "2024-01-15T10:25:00Z"
    discovered_by: "worker-exploit-001"
    technique_id: "T1190"
    cwe_id: "CWE-89"
```

## 2. Verification Methodology

### Step 1: Baseline Comparison
Before claiming a finding, establish a baseline:
```bash
# Baseline request (normal behavior)
curl -s -o baseline.txt -w "%{http_code}" "https://target/api/login" \
    -d '{"username":"normaluser","password":"test"}'

# Test request (with payload)
curl -s -o test.txt -w "%{http_code}" "https://target/api/login" \
    -d '{"username":"admin'\'' OR '\''1'\''='\''1","password":"test"}'

# Compare: if response differs meaningfully, finding may be valid
diff baseline.txt test.txt
```

### Step 2: Negative Control
Prove the vulnerability by showing what happens WITHOUT the payload:
- Same request with normal input → expected behavior
- Same request with payload → unexpected behavior
- If both produce the same result → likely false positive

### Step 3: False Positive Elimination

| Check | How to Verify |
|-------|--------------|
| WAF interference | Test from different source, check if WAF is modifying responses |
| Cached responses | Add cache-busting parameter, compare |
| Rate limiting | Wait and retry, check if behavior persists |
| Application logic | Verify the response actually indicates exploitation, not just an error |
| Environment difference | Confirm finding in the actual target, not a CDN or proxy |

### Step 4: Exploitation Confirmation
For vulnerabilities that allow data access:
```
1. Extract a SPECIFIC, KNOWN value (e.g., your own test account name)
2. Demonstrate you retrieved it through the vulnerability
3. Do NOT extract real user data beyond minimum proof
4. Document the extraction method and limit
```

## 3. Evidence Requirements

### Minimum Evidence Per Severity

| Severity | Required Evidence |
|----------|------------------|
| Critical | Full request/response, PoC script, screenshot, negative control, impact demonstration |
| High | Full request/response, PoC script or screenshot, negative control |
| Medium | Full request/response, reproduction steps |
| Low | Request/response or screenshot, description |
| Info | Description with technical detail |

### Evidence Best Practices
- **Timestamps**: Every piece of evidence must have UTC timestamp
- **Request/Response**: Full HTTP including headers, never truncated
- **Screenshots**: Include URL bar, timestamp, and relevant page content
- **PoC Scripts**: Must be self-contained and reproducible
- **No PII**: Redact any personal data that isn't necessary for proof
- **Chain of custody**: Log how evidence was collected and stored

## 4. Severity Classification

### Critical (CVSS 9.0-10.0)
- Remote code execution without authentication
- Full database compromise
- Authentication bypass affecting all users
- Pre-auth arbitrary file read of sensitive files
- Domain admin compromise

### High (CVSS 7.0-8.9)
- SQL injection with data exfiltration
- Stored XSS in high-privilege context
- SSRF with internal network access
- Privilege escalation to admin
- Authentication token theft/replay

### Medium (CVSS 4.0-6.9)
- Reflected XSS requiring user interaction
- CSRF on state-changing operations
- Information disclosure (stack traces, internal paths)
- Missing security headers with demonstrable impact
- Session fixation

### Low (CVSS 0.1-3.9)
- Self-XSS
- Verbose error messages
- Missing best-practice headers (no demonstrated impact)
- Clickjacking on non-sensitive pages
- Username enumeration

### Informational (CVSS 0.0)
- Outdated software versions (no known exploitable CVE)
- Configuration observations
- Architecture notes
- Potential attack surface without proof

## 5. Finding Deduplication Rules

### Same Finding (Deduplicate)
- Same vulnerability type + same parameter + same endpoint = ONE finding
- Same vulnerability across multiple parameters on ONE endpoint = ONE finding (list all params)
- Same default credential across multiple services of same type = ONE finding

### Different Findings (Keep Separate)
- Same vulnerability type on DIFFERENT endpoints = SEPARATE findings
- Same endpoint but DIFFERENT vulnerability types = SEPARATE findings
- Same vulnerability but different exploitation paths = SEPARATE findings (note relationship)

### Deduplication Checklist
```
1. Check target host + port + path
2. Check vulnerability type (CWE)
3. Check affected parameter(s)
4. If all three match an existing finding → merge
5. If host+type match but different path → keep separate
6. If host+path match but different type → keep separate
```

## 6. Reporting Format

### Finding Report Template
```markdown
## [SEVERITY] FIND-XXX: Title

**CVSS Score**: X.X (Vector)
**CWE**: CWE-XXX
**MITRE**: TXXXX

### Description
[One paragraph explaining the vulnerability]

### Impact
[What an attacker can achieve]

### Evidence
[Request/response pairs, screenshots]

### Reproduction Steps
1. Step one
2. Step two
3. Step three

### Remediation
**Short-term**: [Quick fix]
**Long-term**: [Proper fix]
**References**: [Links to OWASP, CWE, vendor docs]
```

## 7. Validation Decision Tree

```
Finding Detected
|
+-- Does the response differ from baseline?
|   +-- NO --> Likely false positive. Discard.
|   +-- YES --> Continue
|
+-- Does negative control produce normal behavior?
|   +-- NO --> Environment issue. Investigate.
|   +-- YES --> Continue
|
+-- Can you demonstrate actual impact?
|   +-- NO --> Downgrade to Informational or discard
|   +-- YES --> Continue
|
+-- Is the finding in scope?
|   +-- NO --> Document as out-of-scope observation
|   +-- YES --> CONFIRMED FINDING
|
+-- Assign severity based on:
    +-- CVSS score calculation
    +-- Business context (from engagement scope)
    +-- Exploitability (authenticated vs unauth, complexity)
    +-- Impact (confidentiality, integrity, availability)
```
