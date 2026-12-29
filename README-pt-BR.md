<div align="center">

<img src="web/public/neuroartex-logo.svg" width="200" alt="NeuroArtex Logo" />

# NeuroArtex

**Plataforma Autonoma de Red Team & Teste de Penetracao**

*Fork aprimorado do ARTEX — 21 tools extras, engine de avaliacao de risco, API de gerenciamento C2, 65 skills ofensivas, 29 configs MCP, relatorios PDF*

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](https://go.dev)
[![Next.js](https://img.shields.io/badge/Next.js-16.5-000000.svg)](https://nextjs.org)

[README in English](README.md)

</div>

---

## Visao Geral

NeuroArtex e um fork aprimorado do [ARTEX](https://github.com/Autumn-27/ARTEX), o motor autonomo de teste de penetracao dirigido por LLM. Ele mantem todo o fluxo de execucao do ARTEX intacto e adiciona:

- **Engine de Avaliacao de Risco** (portado do ARTEX Ultra): `guard/risk.go` avalia cada chamada de tool contra banco de honeypots, indicadores de ameaca e regras Sigma — bloqueando, pausando ou restringindo chamadas baseado no nivel de risco
- **21 tools extras** no Worker para C2, evasao, reconhecimento e deteccao de honeypots
- **API de Gerenciamento C2**: 6 endpoints HTTP reais para gerenciar frameworks C2 pela UI
- **Deteccao de WAF/Honeypot**: Classificacao passiva de Cloudflare, AWS WAF, Akamai, Imperva, ModSecurity, SafeLine, Alibaba Cloud WAF + 13 fingerprints de produtos honeypot
- **65 skills ofensivas**, 8 adaptadores C2, 29 configs MCP, relatorios PDF, validacao auto-vote

**O que muda do ARTEX**: A cadeia guard ganha um `RiskAssessor` que avalia cada chamada de tool antes da execucao. O Worker ganha 21 tools extras via `agent.NewWorker()`. O servidor ganha 6 endpoints de API para gerenciamento C2. Todo o resto — motor de agentes, roteamento de modelo (llmpool/llmpolicy), rastreamento de budget, verificacao de findings, tratamento de estagnacao — funciona exatamente como no ARTEX upstream.

## Comparacao de Plataformas

| Recurso | ARTEX | NeuroSploit | NeuroArtex |
|---------|-------|-------------|------------|
| **Motor Principal** | Pentest autonomo com LLM | Framework ofensivo baseado em agentes | Motor ARTEX + 20 tools extras no Worker |
| **Adaptadores C2** | — | — | 8 adaptadores Python (CS, Sliver, Havoc, Mythic, BRC4, MSF, Empire, Adaptix) |
| **C2 no Worker** | — | — | 10 tools: gerar beacons, executar comandos, upload/download, tecnicas MITRE |
| **Stealth Engine** | — | — | Payloads evasivos para WAF (8 WAFs, 7 categorias), rotacao de fingerprint TLS |
| **Prompt Shield** | — | — | Protege o LLM contra prompt injection de alvos hostis |
| **Scoring EDR** | — | — | Score de evasao contra 6 plataformas EDR (base de conhecimento) |
| **Caminhos de Ataque AD** | — | — | Import BloodHound + calculo de caminho mais curto Dijkstra |
| **Intel de Credenciais** | — | — | Correlacao cross-service, logica de spray inteligente, deteccao de abuso ADCS |
| **Catalogo LOLBins** | — | — | Busca de LOLBin por SO e tecnica MITRE (Windows/Linux/macOS) |
| **Ataque Cloud** | — | — | Calculo de cadeia de privesc AWS/Azure/GCP (CLI real via skills) |
| **Servidor OOB** | DNS/HTTP nativo | — | Estendido com LDAP/SMTP/FTP + ponte MCP Burp Suite |
| **Relatorios PDF** | Exporta md/csv/json | — | PDF via Typst com template TCM Security |
| **Auto-Vote** | Retest manual | — | Agenda retest automatico para findings de baixa confianca (opt-in) |
| **Configs MCP** | — | — | 29 integracoes de ferramentas pre-configuradas |
| **Skills** | ~40 | 533 definicoes de agentes | 65 skills + 533 agentes ofensivos |
| **Emulacao de Adversario** | — | — | 15 perfis APT (APT28/29/41, Lazarus, Volt Typhoon, etc.) |
| **ICS/OT** | — | — | 10 skills de protocolos industriais (Modbus, OPC-UA, S7comm, etc.) |
| **Temas** | 4 | — | 7 (+ NeuroArtex, Cyber Dark, Red Team) |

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

---

## Como Funciona

NeuroArtex injeta **20 tools extras** no Worker LLM do ARTEX em `server/task_llm.go:893`:

```go
wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window,
    s.agentMaxTurns("worker"), s.neuroArtexExtraTools()...)
```

O Worker LLM ve esses tools junto com os ~50 tools nativos do ARTEX e **decide autonomamente** quando usa-los baseado no contexto da task.

### 20 Tools Extras no Worker

| Tool | O que faz | Requer |
|------|-----------|--------|
| `neuroartex_shield_scan` | Detecta prompt injection no output de ferramentas | Nada (Go) |
| `neuroartex_stealth_request` | Constroi request HTTP com impersonacao de fingerprint TLS | Nada (Go) |
| `neuroartex_evasive_payloads` | Gera payloads XSS/SQLi/CMDi/SSRF/XXE/SSTI com bypass de WAF | Nada (Go) |
| `neuroartex_edr_check` | Pontua tecnicas de evasao contra 6 plataformas EDR | Nada (Go) |
| `neuroartex_oob_listener` | Aloca URL OOB (HTTP/DNS) para testes blind | ARTEX_OOB_PUBLIC_URL |
| `neuroartex_adversary_profile` | Carrega TTPs de 15 grupos APT | Nada (skills) |
| `neuroartex_ics_skill` | Carrega skills de protocolos ICS/OT | Nada (skills) |
| `neuroartex_lolbin_lookup` | Busca LOLBin por SO e proposito | Nada (Go) |
| `neuroartex_credential_correlate` | Analise de credenciais cross-service | Nada (Go) |
| `neuroartex_skill` | Carregador generico para todas as 65 categorias de skills | Nada (skills) |
| `neuroartex_c2_status` | Verifica conectividade do framework C2 | C2 configurado |
| `neuroartex_c2_sessions` | Lista sessoes/beacons ativos do C2 | C2 configurado |
| `neuroartex_c2_execute` | Executa comando via sessao C2 | C2 + sessao ativa |
| `neuroartex_c2_generate` | Gera beacon/implant pelo C2 | C2 configurado |
| `neuroartex_c2_upload` | Upload de arquivo para alvo via C2 | C2 + sessao ativa |
| `neuroartex_c2_download` | Download de arquivo do alvo via C2 | C2 + sessao ativa |
| `neuroartex_install_tool` | Instala ferramenta em runtime (apt/pip) | Runtime Docker |
| `neuroartex_check_tools` | Verifica quais ferramentas estao disponiveis | Nada |
| `neuroartex_operation_plan` | Gera plano operacional (7 fases) | Nada |
| `neuroartex_execute_technique` | Executa tecnica MITRE via C2 | C2 + sessao ativa |

## Adaptadores C2

8 adaptadores Python em `c2/adapters/`:

| Framework | Protocolo | Adaptador |
|-----------|-----------|-----------|
| Cobalt Strike | Aggressor/REST | `cobaltstrike.py` |
| Sliver | gRPC + mTLS | `sliver.py` |
| Havoc | WebSocket | `havoc.py` |
| Mythic | GraphQL | `mythic.py` |
| Brute Ratel C4 | REST API | `bruteratel.py` |
| Metasploit | MSFRPC | `metasploit.py` |
| Empire | REST API | `empire.py` |
| Adaptix C2 | REST API | `adaptix.py` |

## Geracao de Relatorio PDF

Gera relatorios profissionais de pentest via [Typst](https://typst.app/) com estrutura baseada no [TCM Security Sample Report](https://github.com/hmaverickadams/TCM-Security-Sample-Pentest-Report).

API: `GET /api/findings/export?format=pdf&company=...&assessor=...`

## Auto-Vote para Validacao de Findings

Re-verificacao automatica de findings de baixa confianca (opt-in via Settings → `neuroartex_auto_vote` = `true`). Usa o sistema nativo de retest do ARTEX.

## Skills (65 Categorias)

Skills sao arquivos markdown que o Worker LLM le e executa via Bash com comandos reais — AD, Web, Cloud, Mobile, Exploit Dev, Red Team Ops, C2 Ops, Pos-Exploracao, 15 perfis APT, 10 protocolos ICS/OT, e mais.

## Configs MCP (29 Ferramentas)

Nmap, Nuclei, Nikto, WPScan, ZAProxy, Feroxbuster, FFuf, Gobuster, Dirsearch, SQLMap, Metasploit, Burp Suite, Subfinder, Amass, Httpx, BloodHound, CrackMapExec, Impacket, Responder, Hashcat, John, Radare2, Frida, Ghidra, Cobalt Strike, ADB, Playwright, Wireshark, WAF Evasion.

Auto-detectar: `./scripts/setup-mcps.sh`

---

## Inicio Rapido

### Docker (Recomendado)

```bash
git clone https://github.com/JoasASantos/NeuroArtex.git
cd NeuroArtex
docker compose -f docker-compose.neuroartex.yml up -d
```

### Setup Automatizado

```bash
git clone https://github.com/JoasASantos/NeuroArtex.git
cd NeuroArtex
chmod +x setup.sh
./setup.sh
```

## Baseado Em

- [ARTEX](https://github.com/Autumn-27/ARTEX) — Motor autonomo de pentest
- [NeuroSploit](https://github.com/JoasASantos/NeuroSploit) — 533 definicoes de agentes ofensivos

## Licenca

GNU Affero General Public License v3.0 — veja [LICENSE](LICENSE).
