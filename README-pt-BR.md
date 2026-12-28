<div align="center">

<img src="web/public/neuroartex-logo.svg" width="200" alt="NeuroArtex Logo" />

# NeuroArtex

**Plataforma Autonoma de Red Team & Teste de Penetracao**

*Evolucao do ARTEX — orquestracao C2, arsenal customizado, workers com IA inteligente, automacao de kill chain e integracao multi-agente*

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](https://go.dev)
[![Next.js](https://img.shields.io/badge/Next.js-16.5-000000.svg)](https://nextjs.org)

[README in English](README.md)

</div>

---

## Visao Geral

NeuroArtex e uma plataforma autonoma de pentest e red team de proxima geracao, evoluida do [ARTEX](https://github.com/Autumn-27/ARTEX). Combina um motor de teste autonomo com LLM, orquestracao de frameworks C2, gerenciamento de arsenal customizado, testes de seguranca mobile, inteligencia de modelo e integracao com agentes de IA modernos.

## Comparacao de Plataformas

| Recurso | ARTEX | NeuroSploit | NeuroArtex |
|---------|-------|-------------|------------|
| **Motor Principal** | Pentest com LLM | Framework ofensivo baseado em agentes | Plataforma autonoma completa de red team |
| **Frameworks C2** | — | — | 8 frameworks (CS, Sliver, Havoc, Mythic, BRC4, MSF, Empire, Adaptix) |
| **Ops Autonomas C2** | — | — | Geracao de beacon, shellcode, dump de credenciais, privesc, mov. lateral (25 tecnicas MITRE) |
| **Arsenal Customizado** | — | — | Importe seus artefatos, executaveis, TTPs (formato Atomic Red Team / CALDERA) |
| **Pentest Mobile** | Basico | — | MobSF + vPhone + APKSim + REA + Frida (19 metodos) + IDA Pro |
| **Analise Binaria** | Ghidra | — | Radare2 (18 metodos) + IDA Pro + Ghidra + objection |
| **Sistema de Workers** | Agente unico | Agentes estaticos | Pool multi-worker com modelos IA por tipo + inteligencia |
| **Roteamento de Modelo** | — | — | 6 estrategias + fallback chains + override em runtime |
| **Inteligencia de Modelo** | — | — | Selecao de modelo por contexto, tracking de qualidade, sugestoes automaticas |
| **Planejador Kill Chain** | — | — | 8 fases, 7 templates, execucao autonoma |
| **Modo Deep** | — | — | Rodadas iterativas de ataque (5 modos), memory-aware, descoberta automatica de caminhos |
| **Gates de Validacao** | — | — | 6 tipos de gate, deteccao de falso positivo, votacao multi-agente |
| **Memoria Persistente** | — | — | Memoria compartilhada com PostgreSQL + motor de auto-aprendizado |
| **Evasao de WAF** | — | — | 10 WAFs (Cloudflare, Akamai, etc.), 12 tecnicas, 10 encodings |
| **Deteccao de Honeypot** | — | — | 8 tipos de honeypot, canary tokens, deteccao de tarpit |
| **Automacao de Browser** | — | — | Playwright + Chrome DevTools Protocol |
| **Bridge ADB** | — | — | 35 metodos para pentest de dispositivos Android |
| **Setup** | Manual | Manual | Instalador automatizado + Docker + correcao automatica de erros |

---

## Capturas de Tela

### Painel de Tarefas
<img src="docs/screenshots/01-tasks-dashboard.jpg" width="800" alt="Painel de Tarefas" />

### Configuracoes de Engajamento
Configure gates de validacao, votacao multi-agente, planejador kill chain e integracao de ferramentas.
<img src="docs/screenshots/02-engagement-settings.jpg" width="800" alt="Configuracoes de Engajamento" />

### Gates de Validacao
Revise e gerencie validacao de achados — deteccao de falso positivo, verificacao de exploit, confirmacao de severidade.
<img src="docs/screenshots/03-validation-gates.jpg" width="800" alt="Gates de Validacao" />

### Planejador Kill Chain
Planeje e execute engajamentos completos de cyber kill chain de forma autonoma — 8 fases do reconhecimento a limpeza.
<img src="docs/screenshots/04-kill-chain-planner.jpg" width="800" alt="Planejador Kill Chain" />

### Modo de Execucao Deep
Teste iterativo profundo com memoria — 5 modos (Rapido/Padrao/Profundo/Exaustivo/Customizado) e 6 estrategias.
<img src="docs/screenshots/05-deep-mode.jpg" width="800" alt="Modo Deep" />

### Arsenal Customizado
Importe seus proprios artefatos, executaveis, TTPs e tecnicas — compativel com Atomic Red Team / CALDERA.
<img src="docs/screenshots/06-custom-arsenal.jpg" width="800" alt="Arsenal Customizado" />

### Cadeias de Ataque
Cadeias de ataque multi-step pre-construidas com visualizacao em cards e grafo.
<img src="docs/screenshots/07-attack-chains.jpg" width="800" alt="Cadeias de Ataque" />

### Automacao de Browser e DevTools
Automacao de browser com Playwright e integracao Chrome DevTools Protocol para pentest web.
<img src="docs/screenshots/08-browser-automation.jpg" width="800" alt="Automacao de Browser" />

### Configuracao e Roteamento de Modelo
Selecao multi-modelo, estrategias de roteamento, fallback chains e gerenciamento de provedores.
<img src="docs/screenshots/09-model-routing.jpg" width="800" alt="Roteamento de Modelo" />

### Inteligencia de Modelo
Selecao de modelo por IA com override em runtime — consciente do contexto, tracking de qualidade, otimizacao de custo.
<img src="docs/screenshots/10-model-intelligence.jpg" width="800" alt="Inteligencia de Modelo" />

### Sessoes de Workers
Sessoes de trabalho ativas com checkpoints, historico e capacidade de retomada.
<img src="docs/screenshots/11-worker-sessions.jpg" width="800" alt="Sessoes de Workers" />

### Analise Binaria
Engenharia reversa com console Radare2, IDA Pro, Ghidra, Binary Ninja, Hopper e objection.
<img src="docs/screenshots/12-binary-analysis.jpg" width="800" alt="Analise Binaria" />

### Instrumentacao Frida
Instrumentacao dinamica para Android e iOS — bypass de SSL pinning, bypass de deteccao root, extracao de criptografia e mais.
<img src="docs/screenshots/13-frida-hooks.jpg" width="800" alt="Hooks Frida" />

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

### A Partir do Codigo Fonte

```bash
# Backend
go build -o neuroartex ./cmd/artex
go build -o neuroartex-mcp ./cmd/neuroartex-mcp-server

# Frontend
cd web && npm install && npm run build

# Iniciar
./neuroartex -data ./data -key ./keys -config ./config.json
```

## Licenca

GNU Affero General Public License v3.0 — veja [LICENSE](LICENSE).
