---
name: sandworm
description: "Sandworm (Seashell Blizzard / Voodoo Bear / IRIDIUM / Electrum / TeleBots / Iron Viking) adversary emulation profile — Russia GRU Unit 74455, destructive operations and critical infrastructure attacks."
metadata:
  subdomain: adversary-emulation
  tags: [sandworm, seashell-blizzard, voodoo-bear, iridium, russia, gru, destructive, ics, critical-infrastructure, G0034]
  mitre_attack: [T1190, T1566.001, T1195.002, T1078, T1059.001, T1059.003, T1059.006, T1047, T1053.005, T1547.001, T1543.003, T1068, T1055, T1027, T1036, T1070, T1562, T1003, T1110, T1552, T1021, T1550.002, T1570, T1560, T1071.001, T1573, T1090, T1095, T1485, T1486, T1489, T1490, T1495, T1561]
---

# Sandworm (Seashell Blizzard) — Adversary Emulation Profile

Sandworm (MITRE ATT&CK **G0034**; also Seashell Blizzard, Voodoo Bear, IRIDIUM, Electrum, TeleBots, Iron Viking) is Russia's most destructive cyber operations unit, attributed to **GRU Unit 74455** (Main Centre for Special Technologies / GTsST). Responsible for the most impactful cyber attacks in history: NotPetya ($10B+ global damages), Industroyer (Ukraine power grid blackouts), Olympic Destroyer, and sustained destructive campaigns against Ukraine since 2022.

## Attribution & Motivation

- **Sponsor:** Russian Federation — GRU, Military Unit 74455.
- **Motivation:** **Destructive** operations in support of Russian military objectives, **sabotage** of critical infrastructure, and **influence** operations. Secondary espionage role.
- **Confidence:** **High** — DOJ indictment of 6 GRU officers (2020), Five Eyes attribution, extensive technical analysis.

## Targeting

- **Sectors:** Energy (power grid), government, financial services, media, transportation, elections, sports (Olympics), IT service providers.
- **Regions:** Ukraine (primary — integral to Russia's hybrid warfare), Georgia, France, South Korea, global (NotPetya).

## Notable Campaigns

- **2015 — Ukraine power grid (Industroyer/BlackEnergy).** First confirmed cyber attack causing a power blackout. Targeted three Ukrainian power distribution companies; ~230,000 customers lost power.
- **2016 — Ukraine power grid (Industroyer/CrashOverride).** Second power grid attack using purpose-built ICS malware. Automated attack against transmission-level substation.
- **2017 — NotPetya.** Destructive wiper masquerading as ransomware, distributed via Ukrainian accounting software (M.E.Doc supply chain). $10B+ global damages. The most economically destructive cyber attack in history.
- **2018 — Olympic Destroyer.** Destructive attack on Pyeongchang Winter Olympics opening ceremony IT infrastructure. False-flag indicators planted to attribute to North Korea/China.
- **2022–present — Ukraine war cyber operations.** WhisperGate, HermeticWiper, CaddyWiper, Industroyer2, AcidRain (Viasat), and ongoing destructive campaigns coordinated with kinetic military operations.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1190** — Exploit public-facing applications (Exchange, Confluence, FortiGate).
- **T1566.001** — Spearphishing with malicious documents.
- **T1195.002** — Supply-chain compromise (M.E.Doc for NotPetya).
- **T1078** — Valid accounts.

### Execution
- **T1059.001 / .003 / .006** — PowerShell, cmd, Python.
- **T1047** — WMI.
- **T1053.005** — Scheduled tasks.

### Persistence
- **T1547.001** — Registry persistence.
- **T1543.003** — Windows services.

### Defense Evasion
- **T1027** — Obfuscation and custom packing.
- **T1036** — Masquerading (Olympic Destroyer false-flags).
- **T1562** — Disable security tools.
- **T1070** — Indicator removal.

### Impact (Primary Objective)
- **T1485** — Data destruction (wipers: NotPetya, WhisperGate, HermeticWiper, CaddyWiper, etc.).
- **T1486** — Data encryption (NotPetya masquerading as ransomware with no decryption capability).
- **T1489** — Service stop.
- **T1490** — Inhibit system recovery (MBR overwrite, partition table destruction).
- **T1495** — Firmware corruption (AcidRain targeting Viasat satellite modems).
- **T1561** — Disk wipe (MBR and partition table destruction).

### ICS-Specific TTPs
- **Industroyer/CrashOverride** — Purpose-built ICS malware supporting IEC 60870-5-101, IEC 60870-5-104, IEC 61850, and OPC DA protocols.
- **Industroyer2 (2022)** — Updated ICS malware targeting Ukrainian energy infrastructure.
- Direct manipulation of SCADA/HMI systems to open circuit breakers.

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **Industroyer / CrashOverride** | ICS malware | Multi-protocol ICS attack framework (IEC 101/104, 61850, OPC DA) |
| **Industroyer2** | ICS malware | Updated single-protocol variant (IEC 104) |
| **NotPetya** | Wiper | Destructive wiper using EternalBlue/EternalRomance + Mimikatz |
| **BlackEnergy** | RAT/ICS | Modular backdoor with ICS-targeting plugins |
| **WhisperGate** | Wiper | MBR overwrite + file corrupter, deployed January 2022 |
| **HermeticWiper** | Wiper | Signed driver-based disk wiper, February 2022 |
| **CaddyWiper** | Wiper | Lightweight wiper deployed against Ukrainian organizations |
| **AcidRain** | Firmware wiper | Wiped Viasat KA-SAT satellite modem firmware |
| **Olympic Destroyer** | Wiper | Destructive worm with false-flag attribution indicators |
| **GreyEnergy** | RAT | Successor to BlackEnergy for espionage |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `exploit` → `c2` → lateral movement → destructive payload deployment
- **Tempo:** Variable. Espionage phases are patient; destructive phases are rapid and coordinated with external events.
- **Noise level:** Destructive operations are inherently loud. The goal is maximum impact, not stealth.

### Phase Mapping
1. **Recon:** Identify critical infrastructure targets — power grid SCADA/EMS, water treatment, telecom. Map OT network segments.
2. **Initial Access:** Exploit internet-facing services or supply-chain compromise.
3. **IT-to-OT Pivot:** From corporate IT network, identify and compromise engineering workstations and jump hosts to OT/SCADA network.
4. **OT Reconnaissance:** Map SCADA systems, RTUs, PLCs, protocol usage (IEC 104, DNP3, Modbus). Understand operational processes.
5. **Pre-Position Destructive Payload:** Stage wiper on IT systems and ICS-specific malware on OT systems. Configure for time-coordinated detonation.
6. **Execute:** Trigger wipers (IT) and ICS malware (OT) simultaneously. Open circuit breakers, corrupt firmware, destroy data.

### Kill Chain Timing
- **Initial Access → IT Persistence:** Days to weeks
- **IT → OT Pivot:** Weeks to months
- **OT Recon → Payload Ready:** Weeks
- **Detonation:** Coordinated with external events (military operations, holidays, elections)

### Key Differentiators
- Purpose-built ICS malware (not repurposed IT tools).
- Coordinated destructive operations across IT and OT simultaneously.
- False-flag operations to confuse attribution.
- Operations timed to maximize psychological and operational impact.
