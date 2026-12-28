---
name: turla
description: "Turla (Secret Blizzard / Venomous Bear / Snake / Uroburos / Waterbug / Krypton) adversary emulation profile — Russia FSB, ultra-stealthy espionage, satellite C2, hijacking other APTs' infrastructure."
metadata:
  subdomain: adversary-emulation
  tags: [turla, secret-blizzard, venomous-bear, snake, uroburos, russia, fsb, espionage, satellite-c2, G0010]
  mitre_attack: [T1583, T1584, T1588, T1566.001, T1566.002, T1189, T1190, T1133, T1078, T1059.001, T1059.003, T1059.005, T1059.006, T1047, T1053.005, T1547.001, T1543.003, T1574.002, T1546, T1068, T1055, T1134, T1014, T1027, T1027.002, T1036, T1070, T1218, T1553, T1562, T1003, T1056, T1552, T1557, T1558, T1021, T1550, T1570, T1560, T1074, T1071, T1573, T1090, T1092, T1095, T1102, T1041]
---

# Turla (Secret Blizzard, Snake) — Adversary Emulation Profile

Turla (MITRE ATT&CK **G0010**; also Secret Blizzard, Venomous Bear, Snake, Uroburos, Waterbug, Krypton, Iron Hunter, WhiteBear) is a Russia-linked cyber-espionage group attributed to the **FSB** (Federal Security Service), active since at least 2004. Turla is considered one of the most technically sophisticated state-sponsored threat actors, known for satellite-based C2, hijacking other threat groups' infrastructure, and an arsenal spanning Windows, Linux, and even network device implants. In May 2023, the FBI disrupted the Snake malware network that had been operational for nearly 20 years.

## Attribution & Motivation

- **Sponsor:** Russian Federation — FSB (Center 16, Military Unit 71330, possibly also Unit 64829).
- **Motivation:** Strategic **espionage** — foreign affairs, military, diplomatic, and research intelligence. Long-dwell, high-value target focus.
- **Confidence:** **High** — FBI/DOJ disruption of Snake (Operation MEDUSA, 2023), Estonian KAPO attribution, Five Eyes joint advisory.

## Targeting

- **Sectors:** Government (foreign affairs, defense, interior ministries), diplomatic missions, military, research institutions, media, IT organizations.
- **Regions:** Global, with emphasis on NATO countries, former Soviet states, Middle East. Over 50 countries targeted.

## Notable Campaigns

- **2008 — Agent.BTZ / Pentagon breach.** USB-based worm compromised U.S. CENTCOM classified networks. Led to creation of U.S. Cyber Command.
- **2014–2023 — Snake (Uroburos) global espionage network.** Peer-to-peer implant network spanning 50+ countries, operational for ~20 years. Disrupted by FBI Operation MEDUSA in May 2023.
- **2015 — Satellite C2.** Turla hijacked satellite internet connections to create untraceable C2 channels via DVB-S satellite links.
- **2019–2020 — OilRig infrastructure hijacking.** Turla compromised APT34/OilRig's C2 infrastructure and used it to access OilRig's victims — a "fourth party" collection operation.
- **2022–2024 — Hijacking Pakistani and Kazakh APTs.** Secret Blizzard deployed its own backdoors via other groups' C2 infrastructure, including Storm-0156 (Pakistan-linked) and an unnamed Kazakh group, to access their victims without direct targeting.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1189** — Watering hole attacks (a Turla hallmark — compromising websites frequented by target organizations).
- **T1566.001 / .002** — Spearphishing with attachments and links.
- **T1190** — Exploit public-facing applications.
- **T1078** — Valid accounts.
- **Infrastructure hijacking** — Compromise another APT's C2 and backdoor their victims.

### Execution
- **T1059.001 / .003 / .005 / .006** — PowerShell, cmd, VBScript, Python.
- **T1047** — WMI.

### Persistence
- **T1547.001** — Registry Run keys.
- **T1543.003** — Windows services (Snake installs as a service).
- **T1574.002** — DLL side-loading.
- **T1546** — Event-triggered execution.

### Defense Evasion
- **T1014** — Rootkit (Snake/Uroburos includes a kernel-mode rootkit).
- **T1027 / .002** — Obfuscation and packing. Snake uses custom encryption for all communications.
- **T1036** — Masquerading.
- **T1070** — Indicator removal.
- **T1553** — Subvert trust controls.

### Credential Access
- **T1003** — Credential dumping.
- **T1056** — Keylogging (custom keyloggers).
- **T1557** — NTLM interception.
- **T1558** — Kerberos ticket theft.

### C2 (Most Sophisticated in Any APT)
- **T1071** — HTTP/HTTPS C2 with legitimate-looking traffic.
- **T1092** — Communication through removable media (air-gapped network bridging).
- **T1095** — Custom protocols (Snake's encrypted P2P protocol).
- **T1090** — Multi-layer proxy chains. Snake nodes relay traffic through each other globally.
- **T1102** — Web services for C2.
- **Satellite C2** — Hijacking DVB-S satellite internet for one-way C2.

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **Snake / Uroburos** | Implant + Rootkit | Peer-to-peer kernel rootkit; encrypted P2P communication across global victim network |
| **Kazuar** | Backdoor | Full-featured .NET backdoor with extensive evasion; C2 via webDAV |
| **Carbon** | Framework | Modular post-exploitation framework with P2P communication |
| **ComRAT v4** | Backdoor | C2 via Gmail (reads commands from drafts) |
| **Gazer / WhiteBear** | Backdoor | Stealthy second-stage backdoor |
| **LightNeuron** | Email implant | Exchange transport agent backdoor for email interception/exfil |
| **Crutch** | Backdoor | Dropbox-based C2; document theft |
| **TinyTurla / TinyTurla-NG** | Backdoor | Lightweight backup backdoor, minimal footprint |
| **Pelmeni** | Wrapper | Wraps other groups' malware with Turla C2 for infrastructure hijacking |
| **DeliveryCheck / GAMEDAY** | Backdoor | Scheduled task-based persistent backdoor for Ukrainian targets |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` (watering hole setup) → `exploit` → `c2` (multi-layer) → lateral → collection → `exfil`
- **Tempo:** Extremely slow and patient. Months of quiet access. Years of dwell.
- **Noise level:** Minimal. Turla is among the stealthiest APTs.

### Phase Mapping
1. **Recon:** Identify websites frequented by target organization. Set up watering hole with browser exploit or social engineering download.
2. **Initial Access:** Watering hole delivers first-stage dropper. Alternative: spearphishing with diplomatic-themed lure. Alternative: compromise another APT's C2 and backdoor their victims.
3. **Multi-Stage Deployment:** First stage (TinyTurla) → reconnaissance → second stage (Kazuar/Carbon) → full implant (Snake).
4. **C2 Architecture:** Establish multi-hop relay through Snake P2P network. Use satellite links if available. Gmail drafts for backup C2.
5. **Lateral Movement:** Extremely cautious. Only move to high-value targets. Use legitimate admin tools.
6. **Collection:** Email (LightNeuron on Exchange), documents, diplomatic communications. Focus on classified/sensitive networks.
7. **Air-Gap Bridging:** If target has air-gapped network, use USB-based implant (Agent.BTZ lineage) to bridge.

### Kill Chain Timing
- **Watering hole → First callback:** Days to weeks
- **First stage → Full implant:** 2-8 weeks (careful assessment)
- **Full implant → Lateral movement:** Weeks to months
- **Active dwell time:** Years (Snake network: ~20 years)

### Key Differentiators
- Multi-decade operational persistence.
- Hijacks other APTs' infrastructure as a collection method.
- Satellite C2 — only known group to use this technique.
- Air-gap bridging capability.
- Kernel rootkit with global P2P relay network.
