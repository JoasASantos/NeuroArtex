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
| **Caminhos de Ataque AD** | — | — | Integracao BloodHound, caminho mais curto Dijkstra, 35+ tecnicas (ADCS ESC1-ESC13) |
| **Lab de Evasao EDR** | — | — | 6 perfis EDR, matriz de pontuacao, syscalls diretas/indiretas, ofuscacao de sleep |
| **Stealth Engine** | — | — | Payloads evasivos para 8 WAFs, rotacao de fingerprint TLS |
| **Prompt Shield** | — | — | Protecao contra prompt injection de alvos hostis |
| **Emulacao de Adversario** | — | — | 15 perfis APT (APT28/29/41, Lazarus, Volt Typhoon, etc.) |
| **Skills ICS/OT** | — | — | 10 skills de protocolos industriais (Modbus, OPC-UA, S7comm, etc.) |
| **Intel de Credenciais** | — | — | Correlacao cross-service, spray inteligente (9 protocolos), abuso de cert ADCS |
| **Manipulacao de Trafego** | — | — | Interceptacao/modificacao em tempo real, replay JWT, bypass CSRF |
| **Pivoting Autonomo** | — | — | Descoberta de rede, alvos de alto valor, roteamento de pivot |
| **Motor LOLBins** | — | — | Catalogo completo LOLBins/LOLBas, matching por SO, mapeamento MITRE |
| **Container/K8s** | — | — | Escape de container, RBAC K8s, pivot pod-to-node |
| **Privesc Cloud** | — | — | Cadeias de ataque automatizadas AWS/Azure/GCP |
| **OOB + Burp Suite** | — | — | Servidor OOB multi-protocolo + ponte MCP Burp Suite |
| **Setup** | Manual | Manual | Instalador automatizado + Docker + correcao automatica de erros |

---

## Capturas de Tela

### Dashboard
Visao geral com tarefas ativas, achados confirmados, nos de ativos, trocas de trafego e uso de tokens LLM.
<img src="docs/screenshots/01-dashboard.jpg" width="800" alt="Dashboard" />

### Tarefas
Gerencie engajamentos — crie tarefas, acompanhe progresso e veja achados por alvo.
<img src="docs/screenshots/02-tasks.jpg" width="800" alt="Tarefas" />

### Configuracoes de Engajamento
Configure gates de validacao, votacao multi-agente, planejador kill chain e integracao de ferramentas.
<img src="docs/screenshots/03-engagement-settings.jpg" width="800" alt="Configuracoes de Engajamento" />

### Gates de Validacao
Revise e gerencie validacao de achados — deteccao de falso positivo, verificacao de exploit, confirmacao de severidade.
<img src="docs/screenshots/04-validation-gates.jpg" width="800" alt="Gates de Validacao" />

### Planejador Kill Chain
Planeje e execute engajamentos completos de cyber kill chain de forma autonoma — 8 fases do reconhecimento a limpeza.
<img src="docs/screenshots/05-kill-chain-planner.jpg" width="800" alt="Planejador Kill Chain" />

### Modo de Execucao Deep
Teste iterativo profundo com memoria — 5 modos (Rapido/Padrao/Profundo/Exaustivo/Customizado) e 6 estrategias.
<img src="docs/screenshots/06-deep-mode.jpg" width="800" alt="Modo Deep" />

### Arsenal Customizado
Importe seus proprios artefatos, executaveis, TTPs e tecnicas — compativel com Atomic Red Team / CALDERA.
<img src="docs/screenshots/07-custom-arsenal.jpg" width="800" alt="Arsenal Customizado" />

### Cadeias de Ataque
Cadeias de ataque multi-step pre-construidas com visualizacao em cards e grafo.
<img src="docs/screenshots/08-attack-chains.jpg" width="800" alt="Cadeias de Ataque" />

### Automacao de Browser e DevTools
Automacao de browser com Playwright e integracao Chrome DevTools Protocol para pentest web.
<img src="docs/screenshots/09-browser-automation.jpg" width="800" alt="Automacao de Browser" />

### Configuracao e Roteamento de Modelo
Selecao multi-modelo, estrategias de roteamento, fallback chains e gerenciamento de provedores.
<img src="docs/screenshots/10-model-routing.jpg" width="800" alt="Roteamento de Modelo" />

### Inteligencia de Modelo
Selecao de modelo por IA com override em runtime — consciente do contexto, tracking de qualidade, otimizacao de custo.
<img src="docs/screenshots/11-model-intelligence.jpg" width="800" alt="Inteligencia de Modelo" />

### Sessoes de Workers
Sessoes de trabalho ativas com checkpoints, historico e capacidade de retomada.
<img src="docs/screenshots/12-worker-sessions.jpg" width="800" alt="Sessoes de Workers" />

### Analise Binaria
Engenharia reversa com console Radare2, IDA Pro, Ghidra, Binary Ninja, Hopper e objection.
<img src="docs/screenshots/13-binary-analysis.jpg" width="800" alt="Analise Binaria" />

### Instrumentacao Frida
Instrumentacao dinamica para Android e iOS — bypass de SSL pinning, bypass de deteccao root, extracao de criptografia e mais.
<img src="docs/screenshots/14-frida-hooks.jpg" width="800" alt="Hooks Frida" />

### Gerador de Relatorios
Gere relatorios profissionais de pentest em PDF por alvo usando templates Typst — branding customizavel, bilingue (EN/PT-BR).
<img src="docs/screenshots/15-report-generator.jpg" width="800" alt="Gerador de Relatorios" />

### Gerenciamento de Orcamento
Defina limites de gasto por engajamento — pause ou use fallback para modelos mais baratos quando o orcamento se esgotar.
<img src="docs/screenshots/16-budget-management.jpg" width="800" alt="Gerenciamento de Orcamento" />

### Fabrica de Payloads
Geracao de payloads polimorficos com cadeias de encoding multi-camada (SGN, XOR, AES, RC4) — 8 formatos de saida.
<img src="docs/screenshots/17-payload-factory.jpg" width="800" alt="Fabrica de Payloads" />

### Laboratorio de Evasao de EDR
Teste tecnicas de evasao contra 6 plataformas EDR (CrowdStrike, SentinelOne, Defender, Elastic, Carbon Black, Cortex XDR).
<img src="docs/screenshots/18-edr-evasion.jpg" width="800" alt="Laboratorio de Evasao de EDR" />

### Motor de Caminhos de Ataque AD
Analise de caminhos de ataque Active Directory — integracao BloodHound, caminho mais curto Dijkstra, 35+ tecnicas.
<img src="docs/screenshots/19-ad-attack-path.jpg" width="800" alt="Motor de Caminhos AD" />

### Inteligencia de Credenciais
Correlacao de credenciais cross-service, spray inteligente com lockout awareness (9 protocolos), abuso de certificados ADCS.
<img src="docs/screenshots/20-credential-intelligence.jpg" width="800" alt="Inteligencia de Credenciais" />

### Fuzzer de API
Fuzzing de API consciente de schema com valores limites, confusao de tipos e deteccao de mass assignment.
<img src="docs/screenshots/21-api-fuzzer.jpg" width="800" alt="Fuzzer de API" />

### Manipulacao de Trafego
Interceptacao e modificacao de requests/responses em tempo real — replay de JWT, bypass de CSRF, fixacao de sessao.
<img src="docs/screenshots/22-traffic-manipulation.jpg" width="800" alt="Manipulacao de Trafego" />

### Pivoting Autonomo
Descoberta automatica de rede, identificacao de alvos de alto valor e roteamento de caminho de pivot.
<img src="docs/screenshots/23-autonomous-pivoting.jpg" width="800" alt="Pivoting Autonomo" />

### Motor LOLBins / LOLBas
Catalogo de binarios Living Off the Land com matching automatico por SO e versao — mapeamento MITRE ATT&CK.
<img src="docs/screenshots/24-lolbins-catalog.jpg" width="800" alt="Motor LOLBins" />

### Superficie de Ataque Container & Kubernetes
Vetores de escape de container (CVEs, montagens privilegiadas, abuso de cgroup), enumeracao K8s RBAC, pivot pod-to-node.
<img src="docs/screenshots/25-container-k8s.jpg" width="800" alt="Container & K8s" />

### Escalacao de Privilegios Cloud
Cadeias de ataque automatizadas para AWS, Azure e GCP — S3→Lambda→IAM takeover, SSRF→IMDSv1→roubo de credenciais.
<img src="docs/screenshots/26-cloud-privesc.jpg" width="800" alt="Escalacao de Privilegios Cloud" />

### Testes Out-of-Band & Burp Suite MCP
Servidor OOB callback para deteccao de injecao cega (HTTP, DNS, LDAP, SMTP) com integracao Burp Suite MCP.
<img src="docs/screenshots/27-oob-burp.jpg" width="800" alt="OOB & Burp Suite" />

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
