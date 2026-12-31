<div align="center">

<img src="web/public/neuroartex-logo.svg" width="200" alt="NeuroArtex Logo" />

# NeuroArtex

**Autonomous Red Team & Penetration Testing Platform**

*Enhanced fork of ARTEX — 24 extra Worker tools, risk assessment engine, native C2 hub + beacon, custom arsenal, attack chains, 65 offensive skills, 29 MCP configs, PDF reports*

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](https://go.dev)
[![Next.js](https://img.shields.io/badge/Next.js-16.5-000000.svg)](https://nextjs.org)

[README em Portugues](README-pt-BR.md)

</div>

---

## Overview

NeuroArtex is an enhanced fork of [ARTEX](https://github.com/Autumn-27/ARTEX), the LLM-driven autonomous penetration testing engine. It keeps ARTEX's entire execution flow intact (chat → task → worker → tools → findings) and adds:

- **Risk Assessment Engine** (ported from ARTEX Ultra): `guard/risk.go` evaluates every tool call against honeypot databases, threat indicators, and Sigma detection rules — blocking, pausing, or restricting calls based on risk level
- **24 extra Worker tools** (13 capability + 11 C2) for C2, AD/cloud execution, evasion, reconnaissance, and honeypot detection
- **C2 Hub**: native fileless beacon plus 8 external adapters, managed from a real UI (adapters, profiles, sessions, tasks, upload/download, kill)
- **Custom Arsenal & Attack Chains**: upload and deploy your own payloads/artifacts from C2 sessions, and browse the multi-stage chain library
- **Real AD path & cloud chain execution**: the new `neuroartex_ad_path` and `neuroartex_cloud_chain` tools run each step's command on a live native C2 beacon and return per-step output and exit codes
- **WAF/Honeypot detection**: Passive classification of Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity, SafeLine, Alibaba Cloud WAF + 13 honeypot product fingerprints
- **65 offensive skills**, 8 external C2 adapters + native beacon, 29 MCP configs, PDF reports, auto-vote validation

**What changes from ARTEX**: The guard chain gains a `RiskAssessor` that assesses every tool call before execution. The Worker gains 24 extra tools via `agent.NewWorker()`. The server adds the C2 hub (native beacon, sessions, profiles, task queue, custom arsenal, chains), real AD/cloud execution through live beacons, and full UI pages for them. Everything else — the agent engine, model routing (llmpool/llmpolicy), budget tracking, finding verification, stagnation handling — works exactly as in upstream ARTEX.

## Platform Comparison

| Feature | ARTEX | NeuroSploit | NeuroArtex |
|---------|-------|-------------|------------|
| **Core Engine** | LLM-driven autonomous pentest | Agent-based offensive framework | ARTEX engine + risk assessment + 24 Worker tools |
| **Risk Engine** | — | — | RiskEvaluator in guard chain: honeypots, IOCs, Sigma rules, WAF detection |
| **C2 Management** | — | — | C2 Hub UI + API: adapters, profiles, native beacon, sessions, tasks, upload/download, kill |
| **C2 Adapters** | — | — | 8 external Python adapters (CS, Sliver, Havoc, Mythic, BRC4, MSF, Empire, Adaptix) + native fileless beacon |
| **C2 in Worker** | — | — | 11 tools: generate beacons, execute commands, upload/download, arsenal, MITRE techniques |
| **Stealth Engine** | — | — | WAF-evasive payloads (8 WAFs, 7 categories), TLS fingerprint rotation |
| **Prompt Shield** | — | — | Protects LLM from prompt injection in hostile target output |
| **EDR Scoring** | — | — | Evasion score against 6 EDR platforms (knowledge base, not runtime bypass) |
| **AD Attack Paths** | — | — | BloodHound import + Dijkstra shortest path, executable step-by-step on a live C2 beacon via `neuroartex_ad_path` |
| **Credential Intel** | — | — | Cross-service correlation, smart spray logic, ADCS cert abuse detection |
| **LOLBins Catalog** | — | — | Windows/Linux/macOS LOLBin lookup by OS and MITRE technique |
| **Cloud Attack** | — | — | AWS/Azure/GCP privesc chain computation + real CLI execution on a beacon via `neuroartex_cloud_chain` |
| **Custom Arsenal** | — | — | Upload, hash, tag, download and deploy your own artifacts from C2 sessions |
| **Attack Chains** | — | — | Searchable multi-stage chain library shipped with the skills |
| **OOB Server** | Built-in DNS/HTTP | — | Extended with LDAP/SMTP/FTP + Burp Suite MCP bridge |
| **PDF Reports** | md/csv/json export | — | Typst-based PDF with TCM Security template structure |
| **Auto-Vote** | Manual retest | — | Auto-schedule retest for low-confidence findings (opt-in) |
| **MCP Configs** | — | — | 29 pre-configured tool integrations |
| **Skills** | ~40 | 533 agent definitions | 65 skills + 533 offensive agents |
| **Adversary Emulation** | — | — | 15 APT profiles (APT28/29/41, Lazarus, Volt Typhoon, etc.) |
| **ICS/OT** | — | — | 10 industrial protocol skills (Modbus, OPC-UA, S7comm, etc.) |
| **Themes** | 4 | — | 7 (+ NeuroArtex, Cyber Dark, Red Team) |

---

## Screenshots

### Dashboard
<img src="docs/screenshots/01-dashboard.jpg" width="800" alt="Dashboard" />

### Tasks
<img src="docs/screenshots/02-tasks.jpg" width="800" alt="Tasks" />

### Findings
<img src="docs/screenshots/03-findings.jpg" width="800" alt="Findings" />

### Chat
<img src="docs/screenshots/05-chat.jpg" width="800" alt="Chat" />

### C2 Hub
<img src="docs/screenshots/06-c2-hub.jpg" width="800" alt="C2 Hub" />

### C2 Sessions
<img src="docs/screenshots/07-c2-sessions.jpg" width="800" alt="C2 Sessions" />

### Custom Arsenal
<img src="docs/screenshots/08-arsenal.jpg" width="800" alt="Custom Arsenal" />

### Attack Chains
<img src="docs/screenshots/09-chains.jpg" width="800" alt="Attack Chains" />

---

## How It Works

NeuroArtex injects **24 extra tools** into the ARTEX Worker LLM at `server/task_llm.go:893`:

```go
wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window,
    s.agentMaxTurns("worker"), s.neuroArtexExtraTools()...)
```

The Worker LLM sees these tools alongside ARTEX's built-in ~50 tools and **decides autonomously** when to use them based on the task context.

### Risk Assessment Engine (guard chain)

Every tool call now passes through a `RiskEvaluator` before execution:

1. **Honeypot check**: Targets are matched against assets flagged as honeypots in the DB (`db/security_honeypot.go`)
2. **Threat indicator matching**: Domain/IP/URL IOCs from `sec_threat_indicators` table are checked
3. **Sigma rule matching**: Active detection rules (CommandLine|contains) are evaluated against shell commands
4. **WAF classification**: HTTP responses are passively classified against 7 WAF vendors (`security/policy/waf.go`)
5. **Risk verdicts**: `block` (Critical), `pause` → human approval (High), `restrict` → read-only (Medium), `allow` (Low/Info)

This is wired into `guard/guard.go:preToolUse` → runs on **every** tool call, not just NeuroArtex tools.

### C2 Hub, Custom Arsenal & Attack Chains API

The C2 hub is implemented in `server/neuroartex_c2_api.go` and `server/neuroartex_native_c2.go`:

| Endpoint | Method | What it does |
|----------|--------|-------------|
| `/api/neuroartex/c2` | GET/POST | List adapters (tokens masked) or add/update one |
| `/api/neuroartex/c2/{name}` | DELETE | Remove a C2 adapter |
| `/api/neuroartex/c2/{name}/test` | POST | Test connectivity (Python adapter or native state) |
| `/api/neuroartex/c2/{name}/profiles` | GET/POST | List or save native beacon profiles |
| `/api/neuroartex/c2/{name}/sessions` | GET | List active sessions/beacons |
| `/api/neuroartex/c2/{name}/execute` | POST | Queue a command and wait for the beacon result |
| `/api/neuroartex/c2/{name}/generate` | POST | Generate a beacon payload from a profile |
| `/api/neuroartex/c2/{name}/upload` | POST | Upload a file to a session |
| `/api/neuroartex/c2/{name}/download` | POST | Download a file from a session |
| `/api/neuroartex/c2/{name}/kill` | POST | Terminate a session |
| `/api/neuroartex/c2/{name}/tasks` | GET | List queued/completed tasks |
| `/api/neuroartex/arsenal` | GET/POST | List or upload custom arsenal artifacts |
| `/api/neuroartex/arsenal/{id}/download` | GET | Download an artifact |
| `/api/neuroartex/chains` | GET | Browse the attack chain library |
| `/api/neuroartex/beacon/{enroll,checkin,result}` | POST | Native beacon endpoints (public, key/token authenticated) |
| `/api/neuroartex/settings` | GET | NeuroArtex-specific settings |

### 24 Extra Worker Tools

| Tool | What it does | Requires |
|------|-------------|----------|
| `neuroartex_shield_scan` | Detects prompt injection in tool output | Nothing (Go) |
| `neuroartex_stealth_request` | Builds HTTP request with TLS fingerprint impersonation | Nothing (Go) |
| `neuroartex_evasive_payloads` | Generates WAF-bypassing XSS/SQLi/CMDi/SSRF/XXE/SSTI payloads | Nothing (Go) |
| `neuroartex_edr_check` | Scores evasion techniques against 6 EDR platforms | Nothing (Go) |
| `neuroartex_oob_listener` | Allocates OOB callback URL (HTTP/DNS) for blind testing | ARTEX_OOB_PUBLIC_URL |
| `neuroartex_adversary_profile` | Loads TTPs from 15 APT groups | Nothing (skills) |
| `neuroartex_ics_skill` | Loads ICS/OT protocol assessment skills | Nothing (skills) |
| `neuroartex_lolbin_lookup` | LOLBin catalog lookup by OS and purpose | Nothing (Go) |
| `neuroartex_credential_correlate` | Cross-service credential analysis | Nothing (Go) |
| `neuroartex_ad_path` | Compute an AD attack path and execute each step's command on a live C2 session | Native C2 session |
| `neuroartex_cloud_chain` | Compute a cloud privesc chain and execute each step's CLI command on a live C2 session | Native C2 session |
| `neuroartex_skill` | Generic loader for all 65 skill categories | Nothing (skills) |
| `neuroartex_c2_status` | Check C2 framework connectivity | C2 configured |
| `neuroartex_c2_sessions` | List active C2 sessions/beacons | C2 configured |
| `neuroartex_c2_execute` | Execute command via C2 session | C2 + active session |
| `neuroartex_c2_generate` | Generate beacon/implant through C2 | C2 configured |
| `neuroartex_c2_upload` | Upload file to target via C2 | C2 + active session |
| `neuroartex_c2_download` | Download file from target via C2 | C2 + active session |
| `neuroartex_arsenal` | List or deploy custom arsenal artifacts on a C2 session | C2 + active session |
| `neuroartex_install_tool` | Install tool at runtime (apt/pip) | Docker runtime |
| `neuroartex_check_tools` | Check which tools are available | Nothing |
| `neuroartex_operation_plan` | Generate operational plan (7 phases) | Nothing |
| `neuroartex_execute_technique` | Execute MITRE technique via C2 | C2 + active session |
| `neuroartex_honeypot_detect` | Detect honeypots, decoys, canary tokens in target responses | Nothing (Go) |

## C2 Framework Adapters

9 adapters in `c2/adapters/` — 8 external Python adapters plus the built-in native beacon:

| Framework | Protocol | Adapter |
|-----------|----------|---------|
| Native beacon (built-in) | HTTP/HTTPS fileless | `native.py` + `native_beacon_template.py` |
| Cobalt Strike | Aggressor/REST | `cobaltstrike.py` |
| Sliver | gRPC + mTLS | `sliver.py` |
| Havoc | WebSocket | `havoc.py` |
| Mythic | GraphQL | `mythic.py` |
| Brute Ratel C4 | REST API | `bruteratel.py` |
| Metasploit | MSFRPC | `metasploit.py` |
| Empire | REST API | `empire.py` |
| Adaptix C2 | REST API | `adaptix.py` |

Configure in `c2/c2-config.json` with framework URL and API key, or create a `native` adapter in the C2 Hub UI. Native state (profiles, sessions, queued tasks, results) lives in `<c2-config-dir>/native` or `ARTEX_C2_NATIVE_DIR`.

### Native Beacon Flow

1. Create a profile in **C2 Hub → Profiles & beacon**, generate the beacon from the UI or `neuroartex_c2_generate`.
2. Run the generated beacon on the target; it enrolls with the profile's `beacon_key` and checks in.
3. Sessions appear in **C2 Sessions**; commands, uploads and downloads are queued as tasks and picked up at check-in.
4. `neuroartex_ad_path` and `neuroartex_cloud_chain` use the same queue to run real attack-path/chain steps and return per-step output and exit codes.

## PDF Report Generation

Generates professional pentest reports via [Typst](https://typst.app/):

- **Structure based on** [TCM Security Sample Report](https://github.com/hmaverickadams/TCM-Security-Sample-Pentest-Report)
- **Sections**: Cover page, table of contents, executive summary with severity breakdown, risk rating bars, individual findings with CVSS/PoE/evidence/counterevidence, methodology
- **Per-target**: Generate reports for specific engagements, not everything
- **Customizable**: Company name, assessor, logo, date range, classification level
- **API**: `GET /api/findings/export?format=pdf&company=...&assessor=...`
- **Requires**: `typst` binary in PATH

## Auto-Vote Finding Validation

Automatic re-verification of low-confidence findings (opt-in):

- Enabled via Settings → `neuroartex_auto_vote` = `true`
- When a finding has PoE level < 2, or is high/critical without confidence rationale, a retest is automatically scheduled
- Uses ARTEX's native retest system (`db/finding_retests.go`) — a fresh agent re-verifies the finding independently
- Hooked into the scheduler's `fireFindings` loop — runs on every new finding

## Stealth Engine

WAF-evasive payload generation and TLS fingerprint rotation (`stealth/`):

- **8 WAF profiles**: Cloudflare, Akamai, AWS WAF, Imperva, F5, ModSecurity, Sucuri, Barracuda
- **7 payload categories**: XSS, SQLi, command injection, path traversal, SSTI, SSRF, XXE
- **10 encoding methods**: URL, double URL, HTML entity, Unicode, base64, hex, octal, mixed case, comment insertion, whitespace
- **TLS fingerprint impersonation**: Chrome, Firefox, Safari, Edge profiles
- **25 tests passing**

## Prompt Injection Shield

Protection against hostile targets injecting instructions into LLM tool output (`shield/`):

- **12 dangerous patterns**: role assumption, ignore instructions, system prompt override, base64 payloads, etc.
- **Automatic sanitization** before output reaches the LLM agent
- **Risk scoring**: high/medium/low per output
- **15 tests passing**

## EDR Evasion Scoring

Knowledge base for evasion technique scoring (`evasion/`):

- **6 EDR profiles**: CrowdStrike Falcon, SentinelOne, Microsoft Defender, Elastic Security, Carbon Black, Cortex XDR
- **Techniques scored**: Direct/Indirect Syscalls, NTDLL Unhooking, Module Stomping, Sleep Encryption, Stack Spoofing, Thread Pool Abuse, Hardware Breakpoints

## AD Attack Path Engine

Active Directory attack path analysis (`adpath/`):

- **BloodHound JSON/gzip import**: users, computers, groups, domains, OUs, GPOs, cert templates
- **Dijkstra shortest-path** computation (up to 5 paths)
- **35+ techniques**: Kerberoast, AS-REP Roast, DCSync, Shadow Credentials, RBCD, ADCS ESC1-ESC13
- **Risk scoring** with remediation recommendations

## Credential Intelligence

Cross-service credential analysis (`credint/`):

- **9 credential types**: plaintext, NTLM, Kerberos TGT/TGS, certificate, OAuth, API key, SSH key, AWS key
- **Smart spray logic**: lockout-aware, 9 protocols
- **ADCS abuse**: ESC1-ESC13 attack identification
- **Password analysis**: entropy, pattern detection

## Skills (65 Categories)

Skills are markdown files that the Worker LLM reads and executes via Bash. Each skill has real commands — not stubs.

**Offensive skills**: AD (Kerberoasting, ADCS, coercion/relay, delegation, GPO), Web (SQLi, XSS, SSRF, SSTI), Cloud (AWS/Azure/GCP privesc), Mobile (Android/iOS), Exploit Dev, Reverse Engineering, Red Team Ops, C2 Ops, Post-Exploitation, Stealth

**Operations skills**: Cloud assessment (real aws/az/gcloud CLI), container escape (nsenter, mount, cgroup), multi-pivot (chisel, ligolo, SSH), exfiltration (DNS/HTTP/ICMP/SMB), defense evasion (AMSI/ETW/EDR bypass), cleanup (log clearing, artifact removal), phishing engine (GoPhish, Evilginx3)

**Assessment skills**: 15 APT adversary emulation profiles, 10 ICS/OT protocol skills, decoy/honeypot detection, OPSEC, finding protocol

24 skills have `mcps:` bindings that gate specific MCP tools.

## MCP Configs (29 Tools)

Pre-configured MCP server definitions in `mcp/configs/`:

| Category | Tools |
|----------|-------|
| Scanning | Nmap, Nuclei, Nikto, WPScan, ZAProxy, Feroxbuster |
| Fuzzing | FFuf, Gobuster, Dirsearch |
| Exploitation | SQLMap, Metasploit, Burp Suite |
| Recon | Subfinder, Amass, Httpx |
| AD/Network | BloodHound, CrackMapExec, Impacket, Responder |
| Cracking | Hashcat, John |
| RE/Analysis | Radare2, Frida, Ghidra |
| C2 | Cobalt Strike |
| Mobile | ADB |
| Browser | Playwright |
| Traffic | Wireshark (tshark) |
| Evasion | WAF Evasion |

Auto-detect installed tools: `./scripts/setup-mcps.sh`

## 533 Offensive Agents

Agent definitions from [NeuroSploit](https://github.com/JoasASantos/NeuroSploit) in `agents_md/` — vulnerability classes, infrastructure attacks, code analysis, attack chains, mobile security, recon, AI/LLM security.

---

## Quick Start

### Docker (Recommended)

```bash
git clone https://github.com/JoasASantos/NeuroArtex.git
cd NeuroArtex
docker compose -f docker-compose.neuroartex.yml up -d --build
```

Open the web UI at `http://localhost:3333` (API on `http://localhost:8787`). The container reads `ARTEX_PG_*` and listens on `ARTEX_ADDR` (`0.0.0.0:8787` in Compose).

### Automated Setup

```bash
git clone https://github.com/JoasASantos/NeuroArtex.git
cd NeuroArtex
chmod +x setup.sh
./setup.sh
```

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
- **c2** — C2 framework connections (see `c2/c2-config.json`); native C2 state can be redirected with `ARTEX_C2_NATIVE_DIR`
- **subscription** — MCP server settings and external agent providers

ARTEX's native model routing, budget, and all other settings work as documented upstream.

---

## Project Structure

```
NeuroArtex/
├── cmd/                        # Go binaries
│   ├── artex/                  # Main server
│   └── neuroartex-mcp-server/  # MCP server
├── server/                     # HTTP API + NeuroArtex hooks
│   ├── neuroartex_bridge.go    # Lazy-init bridge for extra tools
│   ├── finding_autovote.go     # Auto-vote system
│   └── neuroartex_scheduler_hook.go  # OnFinding hook
├── integration/                # Worker tools bridge + C2 bridge
│   ├── tools_bridge.go         # 13 capability tools as actool.CoreTool
│   ├── tools_c2_bridge.go      # 11 C2 tools
│   ├── offensive.go            # Capability registry
│   └── enhanced.go             # Shield + stealth integration
├── shield/                     # Prompt injection detection (15 tests)
├── stealth/                    # WAF-evasive payloads + TLS fingerprint (25 tests)
├── evasion/                    # EDR evasion scoring
├── adpath/                     # AD attack path (BloodHound + Dijkstra)
├── credint/                    # Credential intelligence
├── lolbins/                    # LOLBins catalog
├── cloudattack/                # Cloud privesc chains (configured + executable)
├── execx/                      # Executor interface used by AD/cloud execution
├── oob/                        # OOB callback server (HTTP/DNS/LDAP/SMTP)
├── burp/                       # Burp Suite MCP bridge
├── report/                     # PDF generation (pdf.go + Typst templates)
├── c2/adapters/                # 8 external C2 adapters + native beacon
├── skills/                     # 65 offensive skill categories
├── agents_md/                  # 533 agent definitions (from NeuroSploit)
├── mcp/configs/                # 29 pre-configured MCP tool integrations
├── tools/                      # Python tool integrations
│   ├── radare2/                # Radare2 client
│   ├── frida/                  # Frida advanced
│   ├── browser/                # Playwright + DevTools
│   ├── adb/                    # ADB bridge
│   ├── network/                # Nmap, Masscan, Nuclei
│   ├── evasion/                # WAF bypass + honeypot detector
│   └── http/                   # HTTP toolkit
├── web/                        # Next.js frontend
├── scripts/setup-mcps.sh       # MCP auto-detect
├── setup.sh                    # Automated installer
├── Dockerfile.neuroartex       # Multi-stage Docker build
└── docker-compose.neuroartex.yml
```

## Based On

- [ARTEX](https://github.com/Autumn-27/ARTEX) — Core autonomous pentest engine
- [ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra) — Detection rules, self-update, hardened compose
- [artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit) — Offensive skills, C2 adapters, tools
- [NeuroSploit](https://github.com/JoasASantos/NeuroSploit) — 533 offensive agent definitions

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE).
