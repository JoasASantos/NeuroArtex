<div align="center">

<img src="web/public/neuroartex-logo.svg" width="200" alt="NeuroArtex Logo" />

# NeuroArtex

**Autonomous Red Team & Penetration Testing Platform**

*Next-gen evolution of ARTEX — C2 orchestration, custom arsenal, smart AI workers, kill chain automation, and multi-agent integration*

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](https://go.dev)
[![Next.js](https://img.shields.io/badge/Next.js-16.5-000000.svg)](https://nextjs.org)

[README em Portugues](README-pt-BR.md)

</div>

---

## Overview

NeuroArtex is a next-generation autonomous penetration testing and red team platform, evolved from [ARTEX](https://github.com/Autumn-27/ARTEX). It combines an LLM-driven autonomous testing engine with C2 framework orchestration, custom arsenal management, mobile security testing, smart model intelligence, and integration with modern AI coding agents.

## Platform Comparison

| Feature | ARTEX | NeuroSploit | NeuroArtex |
|---------|-------|-------------|------------|
| **Core Engine** | LLM-driven pentest | Agent-based offensive framework | Full autonomous red team platform |
| **C2 Frameworks** | — | — | 8 frameworks (CS, Sliver, Havoc, Mythic, BRC4, MSF, Empire, Adaptix) |
| **C2 Autonomous Ops** | — | — | Beacon gen, shellcode, cred dump, privesc, lateral movement (25 MITRE techniques) |
| **Custom Arsenal** | — | — | Import your own artifacts, executables, TTPs (Atomic Red Team / CALDERA format) |
| **Mobile Pentest** | Basic | — | MobSF + vPhone + APKSim + REA + Frida (19 methods) + IDA Pro |
| **Binary Analysis** | Ghidra | — | Radare2 (18 methods) + IDA Pro + Ghidra + objection |
| **Worker System** | Single agent | Static agents | Multi-worker pool with per-type AI models + smart intelligence |
| **Model Routing** | — | — | 6 strategies + fallback chains + runtime override + cost optimization |
| **Model Intelligence** | — | — | Context-aware model selection, quality tracking, auto-suggestions |
| **Kill Chain Planner** | — | — | 8 phases, 7 templates, autonomous execution |
| **Deep Mode** | — | — | Iterative attack rounds (5 modes), memory-aware, auto path discovery |
| **Validation Gates** | — | — | 6 gate types, false positive detection, multi-agent voting |
| **Persistent Memory** | — | — | PostgreSQL-backed shared memory + self-learning engine |
| **WAF Evasion** | — | — | 10 WAFs (Cloudflare, Akamai, etc.), 12 techniques, 10 encodings |
| **Honeypot Detection** | — | — | 8 honeypot types, canary tokens, tarpit detection |
| **Browser Automation** | — | — | Playwright + Chrome DevTools Protocol |
| **ADB Bridge** | — | — | 35 methods for Android device pentest |
| **Network Tools** | — | — | Nmap, Masscan, Nuclei integration |
| **Agent Integration** | MCP bridge | Markdown agents | Full MCP server + 14 pre-configured tool MCPs |
| **Skills** | 15+ | 533 agent definitions | 52+ skills + 533 offensive agents |
| **Attack Chains** | — | 22 chains | 22 pre-built multi-step chains with graph visualization |
| **Themes** | 4 | — | 7 (+ NeuroArtex, Cyber Dark, Red Team) |
| **Budget Management** | — | — | Per-engagement spending limits, pause/fallback on exhaustion, model pricing |
| **PDF Reports** | — | — | Typst-based per-target reports, TCM Security template, bilingual (EN/PT-BR) |
| **Payload Factory** | — | — | Polymorphic generation, multi-layer encoding (SGN/XOR/AES/RC4), 8 output formats |
| **AD Attack Paths** | — | — | BloodHound integration, Dijkstra shortest-path, 35+ techniques (ADCS ESC1-ESC13) |
| **EDR Evasion Lab** | — | — | 6 EDR profiles, scoring matrix, direct/indirect syscalls, sleep obfuscation |
| **API Fuzzing** | — | — | Schema-aware fuzzing, boundary values, type confusion, mass assignment |
| **Credential Intel** | — | — | Cross-service correlation, smart spray (9 protocols), ADCS cert abuse |
| **Traffic Manipulation** | — | — | Real-time intercept/modify, JWT replay, CSRF bypass, session fixation |
| **Autonomous Pivoting** | — | — | Network discovery, high-value targeting, pivot path routing |
| **LOLBins Engine** | — | — | Full LOLBins/LOLBas catalog, OS matching, MITRE mapping |
| **Container/K8s** | — | — | Container escape, K8s RBAC, pod-to-node pivoting |
| **Cloud Privesc** | — | — | AWS/Azure/GCP automated attack chains |
| **OOB + Burp Suite** | — | — | Multi-protocol OOB server + Burp Suite MCP bridge |
| **Setup** | Manual | Manual | Automated installer + Docker + auto-error correction |

---

## Screenshots

### Dashboard
System-wide overview with active tasks, confirmed findings, asset nodes, traffic exchanges, and LLM token usage.
<img src="docs/screenshots/01-dashboard.jpg" width="800" alt="Dashboard" />

### Tasks
Manage engagements — create tasks, track progress, and view findings per target.
<img src="docs/screenshots/02-tasks.jpg" width="800" alt="Tasks" />

### Engagement Settings
Configure validation gates, multi-agent voting, kill chain planner, and tool integration for each engagement.
<img src="docs/screenshots/03-engagement-settings.jpg" width="800" alt="Engagement Settings" />

### Validation Gates
Review and manage finding validation — false positive detection, exploit verification, severity confirmation.
<img src="docs/screenshots/04-validation-gates.jpg" width="800" alt="Validation Gates" />

### Kill Chain Planner
Plan and execute full cyber kill chain engagements autonomously — 8 phases from reconnaissance to cleanup.
<img src="docs/screenshots/05-kill-chain-planner.jpg" width="800" alt="Kill Chain Planner" />

### Deep Execution Mode
Iterative deep testing with memory — 5 modes (Quick/Standard/Deep/Exhaustive/Custom) and 6 strategies.
<img src="docs/screenshots/06-deep-mode.jpg" width="800" alt="Deep Execution Mode" />

### Custom Arsenal
Import your own artifacts, executables, TTPs and techniques — Atomic Red Team / CALDERA compatible.
<img src="docs/screenshots/07-custom-arsenal.jpg" width="800" alt="Custom Arsenal" />

### Attack Chains
Pre-built multi-step attack chains with card and graph visualization.
<img src="docs/screenshots/08-attack-chains.jpg" width="800" alt="Attack Chains" />

### Browser Automation & DevTools
Playwright browser automation and Chrome DevTools Protocol integration for web pentesting.
<img src="docs/screenshots/09-browser-automation.jpg" width="800" alt="Browser Automation" />

### Model Configuration & Routing
Multi-model selection, routing strategies, fallback chains, and provider management.
<img src="docs/screenshots/10-model-routing.jpg" width="800" alt="Model Routing" />

### Smart Model Intelligence
AI-powered model selection with runtime override — context-aware, quality tracking, cost optimization.
<img src="docs/screenshots/11-model-intelligence.jpg" width="800" alt="Model Intelligence" />

### Worker Sessions
Active work sessions with checkpoints, history, and resume capability.
<img src="docs/screenshots/12-worker-sessions.jpg" width="800" alt="Worker Sessions" />

### Binary Analysis
Reverse engineering with Radare2 console, IDA Pro, Ghidra, Binary Ninja, Hopper, and objection.
<img src="docs/screenshots/13-binary-analysis.jpg" width="800" alt="Binary Analysis" />

### Frida Instrumentation
Dynamic instrumentation for Android and iOS — SSL pinning bypass, root detection bypass, crypto extraction, and more.
<img src="docs/screenshots/14-frida-hooks.jpg" width="800" alt="Frida Hooks" />

### Report Generator
Generate professional PDF pentest reports per target using Typst templates — customizable branding, bilingual (EN/PT-BR).
<img src="docs/screenshots/15-report-generator.jpg" width="800" alt="Report Generator" />

### Budget Management
Set spending limits per engagement — pause or fallback to cheaper models when budget is exhausted.
<img src="docs/screenshots/16-budget-management.jpg" width="800" alt="Budget Management" />

### Payload Factory
Polymorphic payload generation with multi-layer encoding chains (SGN, XOR, AES, RC4) — PE, ELF, DLL, Shellcode, Macro, HTA, MSI, PS1 output formats.
<img src="docs/screenshots/17-payload-factory.jpg" width="800" alt="Payload Factory" />

### EDR Evasion Lab
Test evasion techniques against 6 EDR platforms (CrowdStrike, SentinelOne, Defender, Elastic, Carbon Black, Cortex XDR) with technique scoring matrix.
<img src="docs/screenshots/18-edr-evasion.jpg" width="800" alt="EDR Evasion Lab" />

### AD Attack Path Engine
Active Directory attack path analysis — BloodHound integration, Dijkstra shortest-path, 35+ techniques (Kerberoast, DCSync, ADCS ESC1-ESC13, Shadow Credentials, RBCD).
<img src="docs/screenshots/19-ad-attack-path.jpg" width="800" alt="AD Attack Path Engine" />

### Credential Intelligence
Cross-service credential correlation, lockout-aware smart spraying (9 protocols), ADCS certificate abuse, context-aware wordlist generation.
<img src="docs/screenshots/20-credential-intelligence.jpg" width="800" alt="Credential Intelligence" />

### Smart API Fuzzer
Schema-aware API fuzzing with boundary values, type confusion, and mass assignment detection — GraphQL and REST support.
<img src="docs/screenshots/21-api-fuzzer.jpg" width="800" alt="Smart API Fuzzer" />

### Traffic Manipulation
Real-time request/response interception and modification — JWT token replay, CSRF bypass, session fixation, API version downgrade.
<img src="docs/screenshots/22-traffic-manipulation.jpg" width="800" alt="Traffic Manipulation" />

### Autonomous Pivoting
Automatic network discovery, high-value target identification, and pivot path routing with subnet mapping.
<img src="docs/screenshots/23-autonomous-pivoting.jpg" width="800" alt="Autonomous Pivoting" />

### LOLBins / LOLBas Engine
Living Off the Land binary catalog with auto-matching by OS and version — MITRE ATT&CK technique mapping.
<img src="docs/screenshots/24-lolbins-catalog.jpg" width="800" alt="LOLBins Engine" />

### Container & Kubernetes Attack Surface
Container escape vectors (CVEs, privileged mounts, cgroup abuse), K8s RBAC enumeration, pod-to-node pivoting.
<img src="docs/screenshots/25-container-k8s.jpg" width="800" alt="Container & K8s" />

### Cloud Privilege Escalation
Automated attack chains for AWS, Azure, and GCP — S3→Lambda→IAM takeover, SSRF→IMDSv1→cred theft, Cognito misconfiguration.
<img src="docs/screenshots/26-cloud-privesc.jpg" width="800" alt="Cloud Privilege Escalation" />

### Out-of-Band Testing & Burp Suite MCP
OOB callback server for blind injection detection (HTTP, DNS, LDAP, SMTP) with Burp Suite MCP integration.
<img src="docs/screenshots/27-oob-burp.jpg" width="800" alt="OOB & Burp Suite" />

---

## C2 Command & Control Hub

Unified management of multiple C2 frameworks with autonomous operations:

| Framework | Protocol | Features |
|-----------|----------|----------|
| **Cobalt Strike** | Aggressor/REST | Beacon management, BOFs, lateral movement |
| **Sliver** | gRPC + mTLS | Implant management, pivots, extensions |
| **Adaptix C2** | REST API | Agent control, task dispatch |
| **Havoc** | WebSocket | Demon agents, module execution |
| **Mythic** | GraphQL | Callback management, tasking, C2 profiles |
| **Brute Ratel C4** | REST API | Badger management, evasion modules |
| **Metasploit** | MSFRPC | Session handling, post modules, pivoting |
| **Empire** | REST API | Agent management, stagers, modules |

### C2 Autonomous Operations

When a C2 framework is connected, NeuroArtex can autonomously:
- **Generate beacons/implants** through the connected C2
- **Generate shellcode** with encoding and evasion techniques
- **Credential dumping** — 12 techniques (LSASS, SAM, DCSync, Kerberoast, DPAPI, browser, SSH keys)
- **Persistence** — 14 methods (registry, service, WMI, DLL hijack, golden ticket, skeleton key, shadow credentials)
- **Privilege escalation** — Potato family (Juicy/Sweet/Rogue/God), PrintSpoofer, UAC bypass, token impersonation
- **Lateral movement** — PsExec, WMIExec, SMBExec, Pass-the-Hash, Pass-the-Ticket, WinRM, RDP, SSH
- **Evasion artifacts** — 7 types (loader, dropper, AMSI bypass, ETW bypass, unhooker, syscall stubs, shellcode runner)

## Custom Arsenal

Import your own offensive artifacts and TTP templates — like Atomic Red Team or CALDERA:

- **10 artifact types**: shellcode, executable, script, config, payload, loader, dropper, implant, tool, TTP template
- **TTP templates**: multi-step attack playbooks with variables, MITRE ATT&CK mapping, automation levels
- **Import formats**: Atomic Red Team YAML, CALDERA adversary JSON, or manual creation
- **Worker integration**: artifacts and TTPs are automatically available to workers during engagements
- **Export as skill**: convert any TTP template to a markdown skill file

## Budget Management

Control spending per engagement with automatic actions when budget is exhausted:

- **Per-engagement budgets** in USD with configurable warning thresholds
- **Model pricing table** for 12 models (Opus, Sonnet, Fable, Haiku, GPT-4o, Gemini, DeepSeek, etc.)
- **On budget exhaustion**: pause tasks, fallback to cheaper model, or notify only
- **Spending breakdown** by model and by worker type
- **Per-model limits** to cap usage of expensive models

## Report Generator

Generate professional PDF pentest reports per target or engagement:

- **Typst-based** templates — fast compilation, clean typography
- **TCM Security structure** — cover page, executive summary, scope, findings table, methodology, appendix
- **Customizable branding** — upload company logo, set classification level, tester name
- **Bilingual** — English and Portuguese (PT-BR)
- **Per-target generation** — select specific engagements, not everything
- **2 templates**: Standard (full report) and Minimal (quick summary)

## Smart Model Intelligence

Context-aware AI model selection (optional — does not change default ARTEX behavior):

- **Automatic selection** based on task complexity, phase, reasoning needs, code generation, creativity
- **12 model profiles** with ratings for reasoning, code, creativity, speed, cost
- **Runtime override** — manually switch any worker's model while tasks are running
- **Quality tracking** — records success rate, quality score, latency per model
- **Auto-suggestions** — recommends model changes based on recent performance
- **Budget controls** — cap model cost tier per engagement

## Deep Execution Mode

Iterative testing that continues through multiple rounds using memory to avoid repeats:

| Mode | Rounds | Token Usage | Coverage |
|------|--------|-------------|----------|
| Quick | 1 | ~10K | Surface-level |
| Standard | 3 | ~60K | Standard coverage |
| Deep | 5 | ~500K | Thorough |
| Exhaustive | 10 | ~2M | Maximum coverage |
| Custom | N | Variable | User-defined |

6 strategies: Web Application, API, Network, Mobile, Active Directory, Cloud (AWS/Azure/GCP)

## Mobile Pentest Suite

- **MobSF** — Static and dynamic analysis for APK/IPA
- **vPhone / APKSim / REA** — Cloud and local Android/iOS emulation
- **Frida** — 19 methods, 11 builtin scripts (SSL pinning bypass, root detection bypass, crypto extraction, etc.)
- **ADB Bridge** — 35 methods for Android device pentesting
- **IDA Pro / Ghidra / Radare2** — Binary reverse engineering integration

## Worker Orchestration

Distribute tasks across AI-powered workers with smart model routing:

| Worker Type | Default Model | Purpose |
|-------------|--------------|---------|
| Recon | claude-sonnet-5-6 | Subdomain enum, port scanning, OSINT |
| Exploit | claude-opus-5-6 | Vulnerability exploitation, payload gen |
| C2 | claude-sonnet-5-6 | C2 operations, beacon management |
| Mobile | claude-sonnet-5-6 | Mobile app analysis, Frida hooks |
| Report | claude-haiku-5-5 | Finding documentation |
| Code Audit | claude-opus-5-6 | Source code review |
| Cloud | claude-sonnet-5-6 | AWS/Azure/GCP assessment |
| Binary RE | claude-opus-5-6 | Reverse engineering |

**6 routing strategies**: Round Robin, Least Loaded, Cost Optimized, Capability Match, Latency Optimized, Intelligent (context-aware)

**Fallback chains**: automatic model failover with exponential backoff

**Session continuity**: checkpoint/resume so workers never lose progress

## Validation & Voting

- **6 gate types**: False Positive, Exploit Verify, Severity, Path Discovery, Scope Check, Compliance
- **3 presets**: Strict (all gates), Balanced (default), Fast (minimal)
- **Multi-agent voting**: 4 consensus strategies (majority, unanimous, weighted, quorum)

## WAF Evasion & Honeypot Detection

- **10 WAF signatures**: Cloudflare, Akamai, AWS WAF, Imperva, F5 BigIP, Barracuda, Fortinet, ModSecurity, Sucuri, Radware
- **12 bypass techniques**: case variation, encoding, path traversal, parameter pollution, chunked encoding, Unicode normalization
- **Honeypot detection**: 8 types (web, SSH, Telnet, RDP, SMB, DNS, SMTP, FTP)
- **Canary token scanning**: 7 patterns (AWS keys, URLs, DNS, documents, emails, QR codes, executables)

## Payload Factory

Polymorphic payload generation with multi-layer encoding chains:

- **8 output formats**: PE, ELF, DLL, Shellcode, Office Macro, HTA, MSI, PowerShell
- **6 encoding chains**: SGN, XOR, AES, RC4, XOR Rolling, Custom
- **Target OS**: Windows 10/11/Server 2022, Ubuntu 22.04, macOS Sonoma
- **Architectures**: x64, x86, ARM64
- **Polymorphic iterations**: configurable per payload (default 5)
- **AV/EDR testing**: test generated payloads against detection engines

## AD Attack Path Engine

Active Directory attack path analysis with BloodHound integration:

- **35+ attack techniques**: Kerberoast, AS-REP Roast, DCSync, Pass-the-Hash, Shadow Credentials, RBCD, ADCS ESC1-ESC13, GPO Abuse, ACL Abuse, PetitPotam
- **Dijkstra shortest-path** computation with up to 5 paths per analysis
- **BloodHound JSON/gzip import** parser (users, computers, groups, domains, OUs, GPOs, cert templates)
- **Risk scoring** with findings and remediation recommendations
- **Autonomous execution** via workers with C2 integration

## EDR Evasion Lab

Test and score evasion techniques against endpoint detection platforms:

| EDR | Detection Level | Hook Mode |
|-----|----------------|-----------|
| CrowdStrike Falcon | EXTREME | Kernel + User |
| SentinelOne Singularity | HIGH | Kernel + User |
| Microsoft Defender | HIGH | Kernel + User |
| Elastic Security | MEDIUM | User |
| Carbon Black Response | HIGH | Kernel + User |
| Cortex XDR | HIGH | Kernel + User |

**Techniques scored**: Direct Syscalls, Indirect Syscalls, NTDLL Unhooking, Module Stomping, Sleep Encryption (Ekko/Foliage), Stack Spoofing, Thread Pool Abuse, Hardware Breakpoints

## Credential Intelligence

Cross-service credential analysis and smart spraying:

- **9 credential types**: plaintext, NTLM hash, Kerberos TGT/TGS, certificate, OAuth, API key, SSH key, AWS key
- **Smart spraying**: lockout-aware, 9 protocols (SMB, LDAP, Kerberos, RDP, WinRM, OWA, O365, SSH, FTP)
- **Password analysis**: entropy calculation, pattern detection (keyboard walk, l33t, season+year)
- **ADCS abuse**: ESC1-ESC13 attack identification with certipy commands
- **Context-aware wordlist** generation from collected intelligence

## Container & Kubernetes Exploitation

- **Container escape vectors**: privileged mount, CVE-2024-21626, cgroup v1 release agent, host PID namespace, Docker socket mount
- **K8s resource enumeration**: pods, services, secrets, configmaps, RBAC
- **RBAC abuse**: overprivileged service accounts, cluster-admin bindings
- **Pod-to-node pivoting**: service account token theft, etcd dumping

## Cloud Privilege Escalation

Automated attack chains for major cloud providers:

| Provider | Chain Example | Severity |
|----------|--------------|----------|
| AWS | S3 public → Lambda code injection → IAM role assumption → Account takeover | Critical |
| AWS | SSRF → IMDSv1 access → Temporary credential theft → Lateral movement | Critical |
| AWS | Cognito misconfiguration → Unauthenticated identity pool → Assume role | High |
| Azure | Managed Identity → Key Vault access → Subscription takeover | Critical |
| GCP | Service account key leak → Org-level escalation | Critical |

## Out-of-Band Testing

Multi-protocol OOB callback server for blind injection detection:

- **Protocols**: HTTP, DNS, LDAP, SMTP, FTP
- **Use cases**: blind SQLi, SSRF verification, XXE exfiltration, Log4j (JNDI/LDAP)
- **Burp Suite MCP bridge**: connect Burp Collaborator for professional OOB testing
- **Payload templates**: auto-generated per protocol and injection type

## MCP Server Integration

Connect NeuroArtex to any MCP-compatible AI agent:

```json
{
  "mcpServers": {
    "neuroartex": {
      "command": "neuroartex-mcp-server",
      "args": []
    }
  }
}
```

**14 pre-configured MCP tool integrations**: Radare2, Frida, Nmap, Burp Suite, Nuclei, SQLMap, Metasploit, Ghidra, ADB, Playwright, WAF Evasion, BloodHound, Cobalt Strike

**Compatible agents**: Claude Code, OpenCode, Codex CLI, Gemini CLI, Cursor, Aider, Continue.dev, Windsurf

## Arsenal Kit

52+ offensive skills covering:
- Active Directory (Kerberoasting, ADCS, coercion/relay, delegation abuse, GPO abuse)
- Web Exploitation (SQLi, XSS, SSRF, SSTI, deserialization, file upload)
- Cloud Security (AWS/Azure/GCP privilege escalation, misconfig)
- Mobile Security (Android/iOS static + dynamic analysis)
- Exploit Development and Reverse Engineering
- Red Team Operations and C2 Operations
- Post-Exploitation and Stealth/Fingerprint Control

Plus 533 offensive agent definitions spanning vulnerability classes, infrastructure attacks, code analysis, attack chains, mobile security, recon, and AI/LLM security.

---

## Quick Start

### Docker (Recommended)

```bash
git clone https://github.com/JoasASantos/NeuroArtex.git
cd NeuroArtex
docker compose -f docker-compose.neuroartex.yml up -d
```

### Automated Setup

```bash
git clone https://github.com/JoasASantos/NeuroArtex.git
cd NeuroArtex
chmod +x setup.sh
./setup.sh
```

The installer detects your OS, installs dependencies, sets up PostgreSQL, runs migrations, builds frontend and backend, and verifies everything works.

### From Source

```bash
# Backend
go build -o neuroartex ./cmd/artex
go build -o neuroartex-mcp ./cmd/neuroartex-mcp-server

# Frontend
cd web && npm install && npm run build

# Start
./neuroartex -data ./data -key ./keys -config ./config.json
```

## Configuration

Copy `config.example.json` to `config.json`:

- **database** — PostgreSQL connection
- **c2** — C2 framework connections (host, port, API key per framework)
- **mobile** — MobSF, emulators (vPhone/APKSim/REA), Frida, IDA Pro
- **workers** — Pool size and AI model per worker type
- **workers.intelligence** — Smart model selection (optional, disabled by default)
- **arsenal** — Custom artifact storage path
- **deep_mode** — Default execution mode and round count
- **budget** — Per-engagement spending limits and fallback behavior
- **reports** — Template path, default language, classification level
- **subscription** — MCP server settings and external agent providers

---

## Project Structure

```
NeuroArtex/
├── cmd/                        # Go binaries
│   ├── artex/                  # Main server
│   └── neuroartex-mcp-server/  # MCP server
├── server/                     # HTTP API
├── c2/
│   ├── adapters/               # 8 C2 framework adapters
│   └── operations/             # Autonomous C2 operations engine
├── arsenal/                    # Custom artifact & TTP management
├── mobile/                     # MobSF, emulators, Frida, IDA
├── workers/                    # Worker orchestration, routing, intelligence
├── gates/                      # Validation gates engine
├── voting/                     # Multi-agent consensus
├── planner/                    # Kill chain planner
├── deep/                       # Deep execution engine
├── payload/                    # Polymorphic payload factory
├── evasion/                    # EDR evasion scoring engine
├── adpath/                     # AD attack path engine (BloodHound)
├── credint/                    # Credential intelligence engine
├── fuzzer/                     # Schema-aware API fuzzer
├── trafficmod/                 # Traffic manipulation proxy
├── pivot/                      # Autonomous pivoting engine
├── lolbins/                    # LOLBins/LOLBas catalog
├── container/                  # Container & K8s exploitation
├── cloudattack/                # Cloud privesc chains (AWS/Azure/GCP)
├── oob/                        # OOB callback server
├── burp/                       # Burp Suite MCP bridge
├── memory/                     # Persistent shared memory
├── learning/                   # Self-learning engine
├── reports/                    # Typst PDF report generator + templates
├── subscription/               # Agent provider system
├── skills/                     # 52+ offensive skills
├── agents_md/                  # 533 agent definitions
├── arsenal-kit/                # Full arsenal kit
├── tools/                      # Python tool integrations
│   ├── radare2/                # Radare2 client (18 methods)
│   ├── frida/                  # Frida advanced (19 methods)
│   ├── browser/                # Playwright + DevTools
│   ├── adb/                    # ADB bridge (35 methods)
│   ├── network/                # Nmap, Masscan, Nuclei
│   ├── evasion/                # WAF bypass + honeypot detector
│   └── http/                   # HTTP toolkit (15 methods)
├── mcp/configs/                # 14 pre-configured MCP tool integrations
├── web/                        # Next.js frontend
│   └── src/app/(main)/
│       ├── arsenal/custom/     # Custom Arsenal page
│       ├── redteam/            # C2 Hub, Sessions, Arsenal Kit, Chains, AD Path, Cred Intel, EDR, Payload, Pivot, LOLBins, Container, Cloud, OOB
│       ├── mobile/             # MobSF, Emulators, Frida, Binary Analysis
│       ├── workers/            # Pool, Models, Queue, Sessions, Intelligence
│       ├── gates/              # Validation Gates
│       ├── planner/            # Kill Chain Planner
│       ├── tools/browser/      # Browser Automation
│       ├── reports/            # PDF Report Generator
│       └── settings/           # Engagement, Deep Mode, Budget
├── detections/                 # Detection rule library
├── setup.sh                    # Automated installer
├── Dockerfile.neuroartex       # Multi-stage Docker build
└── docker-compose.neuroartex.yml
```

## Based On

- [ARTEX](https://github.com/Autumn-27/ARTEX) — Core autonomous pentest engine
- [ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra) — Detection rules, self-update, hardened compose
- [artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit) — Offensive skills, C2 adapters, tools
- [NeuroSploit](https://github.com/JoasASantos/NeuroSploit) — 533 offensive agent definitions
- Synapse — Worker orchestration patterns

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE).
