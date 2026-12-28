# NeuroArtex — Pending Items, Improvements & Review Tasks

## Priority 1: Critical / Must-Do

### Backend
- [ ] **Go compilation check** — Run `go build ./...` and fix any import or type errors from the module rename
- [ ] **C2 adapter real API integration** — Current adapters have the structure but need live API endpoint testing against real C2 instances
- [ ] **MobSF Docker integration** — Add MobSF container to `docker-compose.yml` for one-command setup
- [ ] **Database migrations** — Add migration files for new tables: c2_frameworks, c2_sessions, mobile_scans, worker_pool, worker_jobs
- [ ] **API endpoints** — Implement Go HTTP handlers for: `/api/c2/*`, `/api/mobile/*`, `/api/workers/*`, `/api/arsenal/*`
- [ ] **MCP server ↔ backend bridge** — Connect MCP tool dispatch to actual backend API calls (currently returns placeholder text)
- [ ] **Worker job persistence** — Workers currently only have in-memory state; add PostgreSQL backing

### Frontend
- [ ] **npm install & build test** — Run `cd web && npm install && npm run build` to verify no TypeScript errors
- [ ] **API integration** — Frontend pages call API endpoints that don't exist yet — wire them to the backend
- [ ] **i18n strings** — New pages use `t()` for translatable strings but translations haven't been added for non-English locales
- [ ] **Theme regression test** — Verify all 7 themes (default, brutalist, neon, soft-pop, tangerine, neuroartex, cyber-dark, redteam) render correctly in both light and dark modes

### DevOps
- [ ] **Docker Compose update** — Add new services: MobSF, C2 proxy, MCP server
- [ ] **Environment variables** — Document all new env vars in `.env.example`
- [ ] **CI/CD pipeline** — Update GitHub Actions workflows for NeuroArtex branding

---

## Priority 2: Important Enhancements

### C2 Hub
- [ ] Add C2 framework auto-discovery (scan local network for known C2 ports)
- [ ] Add C2 session interaction terminal (web-based shell to beacons)
- [ ] Implement beacon task queuing and results display
- [ ] Add C2 redirector management (from arsenal-kit redirector configs)
- [ ] Support C2 profile import/export

### Mobile
- [ ] Frida script editor (Monaco-based in-browser editor)
- [ ] Real-time Frida console output streaming via WebSocket
- [ ] APK/IPA drag-and-drop upload
- [ ] MobSF report viewer (embedded HTML report)
- [ ] Emulator screenshot/screen capture
- [ ] adb bridge integration for local Android devices
- [ ] Corellium cloud device support

### Workers
- [ ] Worker auto-scaling based on queue depth
- [ ] Worker cost tracking (token usage per worker)
- [ ] Worker output streaming to frontend via SSE
- [ ] Model fallback chains (if primary model fails, try secondary)
- [ ] Worker templates (pre-configured worker chains for common workflows)
- [ ] Integration with Synapse SDK for remote worker management

### MCP Server
- [ ] Add HTTP/SSE transport mode (not just stdio)
- [ ] Add authentication (API key or JWT)
- [ ] Add tool result caching
- [ ] Add rate limiting per session
- [ ] Implement all 30+ tools with real backend calls
- [ ] Add OpenAPI spec generation from tool definitions

### Skills & Agents
- [ ] Skill validation script (verify all 52+ SKILL.md files are well-formed)
- [ ] Agent execution engine (run agents_md definitions autonomously)
- [ ] Skill dependency resolution (some skills need tools installed)
- [ ] Skill marketplace / sharing (import/export skill packs)

---

## Priority 3: Nice-to-Have / Future

### Frontend
- [ ] Dashboard widgets for C2, mobile, and worker stats
- [ ] Real-time notification system (WebSocket push for C2 events, scan completions)
- [ ] Command palette (Cmd+K) for quick access to any feature
- [ ] Terminal emulator component for direct CLI access
- [ ] Network graph visualization for attack paths
- [ ] Report builder with drag-and-drop sections
- [ ] Multi-language support (Portuguese, Spanish, Japanese, etc.)

### Platform
- [ ] Plugin system for third-party tool integration
- [ ] REST API documentation (Swagger/OpenAPI)
- [ ] Kubernetes Helm chart for cloud deployment
- [ ] Terraform modules for cloud infrastructure
- [ ] Self-update mechanism (from ARTEX-Ultra `selfupdate/`)
- [ ] Telemetry opt-in for usage analytics
- [ ] Backup/restore for configurations and findings
- [ ] Multi-tenant support with RBAC

### Integrations
- [ ] Jira/Linear ticket creation from findings
- [ ] Slack/Discord notifications
- [ ] SIEM integration (send findings to Splunk/ELK)
- [ ] Nessus/Qualys import/export
- [ ] Burp Suite proxy bridge
- [ ] BloodHound data import for AD attack paths
- [ ] Nuclei template sync

### Binary Analysis
- [ ] Binary Ninja integration
- [ ] Automated function naming with AI
- [ ] Vulnerability pattern matching in decompiled code
- [ ] Firmware analysis support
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
- [ ] Dependency audit (`npm audit`, `go vet`, safety checks on Python deps)
- [ ] License compliance check (AGPL-3.0 for all code)
- [ ] README accuracy verification
- [ ] Screenshot captures for documentation

---

## Notes

- The Go module rename from `github.com/Autumn-27/artex` to `github.com/BaaRai/NeuroArtex` touched 886 files — a full `go build` is needed to verify correctness
- Python C2 adapters follow the pattern in `c2/adapters/base.py` — extend `C2AdapterBase` class
- Frontend pages use the same pattern as existing ARTEX pages — `api.get()` with `setVisibleInterval()` for polling
- Worker model defaults are configured in `config.example.json` under `workers.models`
- The MCP server supports both stdio (for CLI agents) and HTTP (for web agents) modes
