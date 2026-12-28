# NeuroArtex — Pending Items, Improvements & Review Tasks

## Priority 1: Critical / Must-Do

### Backend
- [ ] **API endpoints** — Implement Go HTTP handlers for: `/api/c2/*`, `/api/mobile/*`, `/api/workers/*`, `/api/arsenal/*`, `/api/gates/*`, `/api/voting/*`, `/api/planner/*`, `/api/memory/*`
- [ ] **MCP server ↔ backend bridge** — Connect MCP tool dispatch to actual backend API calls
- [ ] **C2 adapter real API testing** — Test adapters against real C2 instances
- [ ] **MobSF Docker integration** — Add MobSF container to `docker-compose.yml`
- [x] **Database migrations** — PostgreSQL schema for memories, voting, gates, attack plans, lessons, tool executions, engagement settings
- [x] **Worker job persistence** — Memory store with shared bus + PostgreSQL backing
- [x] **Go compilation check** — All packages pass `go vet`

### Frontend
- [ ] **API integration** — Frontend pages use mock data; wire them to backend REST endpoints
- [ ] **i18n strings** — New pages use `t()` but translations not added for non-English locales
- [ ] **Theme regression test** — Verify all themes render correctly on new pages
- [x] **npm build test** — Build passes with all pages compiled

### DevOps
- [ ] **Docker Compose update** — Add new services: MobSF, C2 proxy, MCP server
- [ ] **Environment variables** — Document all new env vars in `.env.example`
- [ ] **CI/CD pipeline** — Set up GitHub Actions for NeuroArtex

---

## Priority 2: Important Enhancements

### Kill Chain & Planning
- [ ] Kill chain step auto-assignment to workers based on capability matching
- [ ] Real-time kill chain progress visualization with live updates
- [ ] Automated phase transitions (auto-advance when validation gates pass)
- [ ] Kill chain report generation (export to PDF/HTML)
- [ ] Cross-engagement learning (apply lessons from past kill chains)

### Validation Gates
- [ ] Gate pipeline integration into task execution flow
- [ ] Evidence auto-collection (screenshots, network captures during exploitation)
- [ ] Gate result notifications (Slack/Discord/webhook)
- [ ] Gate analytics dashboard (pass/fail rates, common false positive patterns)
- [ ] Custom gate type definitions via config

### Voting System
- [ ] Worker auto-vote based on confidence threshold
- [ ] Vote delegation (worker A defers to worker B for certain finding types)
- [ ] Vote weight based on worker historical accuracy
- [ ] Real-time vote tracking with WebSocket updates
- [ ] Voting session templates for common decision types

### Memory & Learning
- [ ] PostgreSQL-backed MemoryStore implementation (replace InMemoryStore in production)
- [ ] Memory search with vector embeddings (semantic similarity)
- [ ] Cross-engagement memory transfer (import relevant memories from past engagements)
- [ ] Memory decay (reduce confidence over time for stale entries)
- [ ] Learning dashboard (visualize patterns, technique effectiveness over time)

### C2 Hub
- [ ] C2 framework auto-discovery (scan for known C2 ports)
- [ ] C2 session interaction terminal (web-based shell)
- [ ] Beacon task queuing and results display
- [ ] C2 redirector management
- [ ] C2 profile import/export

### Mobile
- [ ] Frida script editor (Monaco in-browser)
- [ ] Real-time Frida console streaming via WebSocket
- [ ] APK/IPA drag-and-drop upload
- [ ] MobSF embedded report viewer
- [ ] Corellium cloud device support
- [x] ADB bridge for local Android devices

### Workers
- [ ] Worker auto-scaling based on queue depth
- [ ] Worker cost tracking (token usage per worker)
- [ ] Worker output streaming via SSE
- [x] Model fallback chains
- [x] Multi-model routing (5 strategies)
- [x] Session continuity (checkpoint/resume)
- [ ] Worker templates (pre-configured chains for common workflows)

### Network & Infrastructure
- [ ] Network topology visualization from scan results
- [ ] Automated credential spraying against discovered services
- [ ] Service-specific exploitation modules (SMB, SSH, RDP, etc.)
- [ ] VLAN/subnet discovery and mapping
- [ ] Active Directory enumeration integration (BloodHound data import)

### MCP Server
- [ ] HTTP/SSE transport mode
- [ ] Authentication (API key/JWT)
- [ ] Tool result caching
- [ ] Rate limiting per session
- [ ] Implement all tools with real backend calls
- [x] MCP configs for 13 security tools

---

## Priority 3: Nice-to-Have / Future

### Frontend
- [ ] Dashboard widgets for all subsystems
- [ ] Real-time notifications (WebSocket)
- [ ] Command palette (Cmd+K)
- [ ] Terminal emulator component
- [ ] Attack graph visualization (D3.js force-directed)
- [ ] Report builder with drag-and-drop
- [ ] Multi-language support (PT-BR, ES, JA)

### Platform
- [ ] Plugin system for third-party tools
- [ ] REST API documentation (Swagger/OpenAPI)
- [ ] Kubernetes Helm chart
- [ ] Terraform modules
- [ ] Self-update mechanism
- [ ] Backup/restore
- [ ] Multi-tenant RBAC

### Integrations
- [ ] Jira/Linear ticket creation from findings
- [ ] Slack/Discord notifications
- [ ] SIEM integration (Splunk/ELK)
- [ ] Nessus/Qualys import/export
- [ ] Burp Suite proxy bridge
- [ ] BloodHound data import
- [ ] Nuclei template sync

### Binary Analysis
- [ ] Binary Ninja integration
- [ ] AI-powered function naming
- [ ] Vulnerability pattern matching in decompiled code
- [ ] Firmware analysis
- [ ] Fuzzer integration (AFL++, libFuzzer)

---

## Review Checklist

Before release:
- [ ] Security review of all API endpoints
- [ ] Credential handling review (no hardcoded secrets)
- [ ] Input validation on all user-facing endpoints
- [ ] Rate limiting on authentication endpoints
- [ ] CORS configuration review
- [ ] CSP headers verification
- [ ] Dependency audit (`npm audit`, `go vet`, safety checks on Python)
- [ ] License compliance check (AGPL-3.0)
- [ ] README accuracy verification
- [ ] Screenshot captures for all new pages

---

## Completed Features Summary

| Feature | Backend | Frontend | Status |
|---------|---------|----------|--------|
| C2 Hub (8 frameworks) | Go + Python | Next.js | Complete |
| Mobile Pentest (MobSF, Frida, ADB) | Python | Next.js | Complete |
| Binary Analysis (Radare2, IDA) | Python | Next.js | Complete |
| Worker Orchestration (18 types) | Go | Next.js | Complete |
| Multi-Model Router (5 strategies) | Go | Next.js | Complete |
| Fallback Chains | Go | Next.js | Complete |
| Session Continuity | Go | Next.js | Complete |
| Browser Pentest (Playwright, DevTools) | Python | Next.js | Complete |
| Persistent Memory (shared bus) | Go | — | Complete |
| Validation Gates | Go | Next.js | Complete |
| Voting/Consensus System | Go | Next.js | Complete |
| Kill Chain Planner | Go | Next.js | Complete |
| Self-Learning Engine | Go | — | Complete |
| ADB Bridge | Python | — | Complete |
| Network Scanner (Nmap, Masscan, Nuclei) | Python | — | Complete |
| WAF Evasion | Python | — | Complete |
| Honeypot Detection | Python | — | Complete |
| PostgreSQL Migrations | SQL | — | Complete |
| MCP Server (30+ tools) | Go | — | Complete |
| MCP Tool Configs (13 tools) | JSON | — | Complete |
| Engagement Settings (feature toggles) | — | Next.js | Complete |
| 3 New Themes | — | CSS | Complete |
| Skills (52+) | Markdown | — | Complete |
| Agents (533) | Markdown | — | Complete |
