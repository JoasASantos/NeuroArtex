<div align="center">

<img src="web/public/neuroartex-logo.svg" width="200" alt="NeuroArtex Logo" />

# NeuroArtex

**Autonomous Red Team & Penetration Testing Platform**

*Next-gen evolution of ARTEX with C2 orchestration, mobile pentest, worker AI, and multi-agent integration*

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](https://go.dev)
[![Next.js](https://img.shields.io/badge/Next.js-15-000000.svg)](https://nextjs.org)

</div>

---

## Overview

NeuroArtex is a next-generation autonomous penetration testing and red team platform, evolved from [ARTEX](https://github.com/BaaRai/ARTEX). It combines an LLM-driven autonomous testing engine with C2 framework orchestration, mobile security testing, worker-based task distribution, and integration with modern AI coding agents.

### Key Differentiators

| Feature | ARTEX | NeuroArtex |
|---------|-------|-----------|
| C2 Frameworks | — | 8 frameworks (CS, Sliver, Havoc, Mythic, BRC4, MSF, Empire, Adaptix) |
| Mobile Pentest | Basic | MobSF + vPhone + APKSim + REA + Frida + IDA Pro |
| Worker System | Single agent | Multi-worker pool with per-type AI models |
| Agent Integration | MCP bridge | Full MCP server for Claude Code, OpenCode, Codex, Gemini CLI |
| Skills | 15+ | 52+ skills + 533 offensive agents |
| Attack Chains | — | 22 pre-built multi-step chains |
| Themes | 4 | 7 (+ NeuroArtex, Cyber Dark, Red Team) |
| Binary Analysis | Ghidra | Ghidra + IDA Pro + Radare2 + objection |

---

## C2 Command & Control Hub

Unified management of multiple C2 frameworks:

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

## Mobile Pentest Suite

- **MobSF** — Static and dynamic analysis for APK/IPA
- **vPhone / APKSim / REA** — Cloud and local Android/iOS emulation
- **Frida** — Dynamic instrumentation with 8+ pre-built hook templates (SSL pinning bypass, root detection bypass, crypto extraction, etc.)
- **IDA Pro / Ghidra** — Binary reverse engineering integration

## Worker Orchestration

Distribute tasks across AI-powered workers, each running an optimized model:

| Worker Type | Default Model | Purpose |
|-------------|--------------|---------|
| Recon | claude-sonnet-5-6 | Subdomain enum, port scanning, OSINT |
| Exploit | claude-opus-5-6 | Vulnerability exploitation |
| C2 | claude-sonnet-5-6 | C2 operations, beacon management |
| Mobile | claude-sonnet-5-6 | Mobile app analysis |
| Report | claude-haiku-5-5 | Finding documentation |
| Code Audit | claude-opus-5-6 | Source code review |
| Cloud | claude-sonnet-5-6 | AWS/Azure/GCP assessment |
| Binary RE | claude-opus-5-6 | Reverse engineering |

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

**Exposed MCP tools**: `neuroartex_status`, `neuroartex_scan`, `neuroartex_findings`, `neuroartex_c2_list`, `neuroartex_c2_interact`, `neuroartex_mobile_scan`, `neuroartex_workers`, `neuroartex_skills`, `neuroartex_chat`, `neuroartex_report`

**Compatible agents**: Claude Code, OpenCode, Codex CLI, Gemini CLI, Cursor, Aider, Continue.dev, Windsurf

## Arsenal Kit

29+ offensive skills covering:
- Active Directory (Kerberoasting, ADCS, coercion/relay, delegation abuse, GPO abuse)
- Web Exploitation (SQLi, XSS, SSRF, SSTI, deserialization, file upload)
- Cloud Security (AWS/Azure/GCP privilege escalation, misconfig)
- Mobile Security (Android/iOS static + dynamic analysis)
- Exploit Development and Reverse Engineering
- Red Team Operations and C2 Operations
- Post-Exploitation and Stealth/Fingerprint Control

Plus 533 offensive agent definitions from neurosploit-rs spanning vulnerability classes, infrastructure attacks, code analysis, attack chains, mobile security, recon, and AI/LLM security.

---

## Quick Start

### Docker

```bash
git clone https://github.com/BaaRai/NeuroArtex.git
cd NeuroArtex
cp config.example.json config.json
# Edit config.json with your settings
docker compose up -d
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
- **c2** — C2 framework connections (host, port, API key per framework)
- **mobile** — MobSF, emulators (vPhone/APKSim/REA), Frida, IDA Pro
- **workers** — Pool size and AI model per worker type
- **subscription** — MCP server settings and external agent providers

---

## Project Structure

```
NeuroArtex/
├── cmd/                        # Go binaries
│   ├── artex/                  # Main server
│   └── neuroartex-mcp-server/  # MCP server
├── server/                     # HTTP API
├── c2/adapters/                # C2 framework adapters
├── mobile/                     # MobSF, emulators, Frida, IDA
├── workers/                    # Worker orchestration
├── subscription/               # Agent provider system
├── skills/                     # 52+ offensive skills
├── agents_md/                  # 533 agent definitions
├── arsenal-kit/                # Full arsenal kit
├── mcp/config/                 # MCP configs (Claude Code, Cursor, etc.)
├── web/                        # Next.js frontend
│   ├── src/app/(main)/redteam/ # C2 Hub, Sessions, Arsenal, Chains
│   ├── src/app/(main)/mobile/  # MobSF, Emulators, Frida, Binary
│   └── src/app/(main)/workers/ # Pool, Models, Queue, Subscriptions
└── detections/                 # Detection rule library
```

## Based On

- [ARTEX](https://github.com/BaaRai/ARTEX) — Core autonomous pentest engine
- [ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra) — Detection rules, self-update, hardened compose
- [artex-arsenal-kit](https://github.com/JoasASantos/artex-arsenal-kit) — Offensive skills, C2 adapters, tools
- neurosploit-rs — 500+ offensive agent definitions
- Synapse — Worker orchestration patterns

## License

GNU Affero General Public License v3.0 — see [LICENSE](LICENSE).
