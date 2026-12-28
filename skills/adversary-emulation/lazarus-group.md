---
name: lazarus-group
description: "Lazarus Group (HIDDEN COBRA / Diamond Sleet / Zinc / Labyrinth Chollima) adversary emulation profile — North Korea RGB, financial theft and destructive operations."
metadata:
  subdomain: adversary-emulation
  tags: [lazarus, hidden-cobra, diamond-sleet, zinc, north-korea, dprk, rgb, financial, destructive, cryptocurrency, G0032]
  mitre_attack: [T1566.001, T1566.002, T1566.003, T1189, T1190, T1195.002, T1078, T1059.001, T1059.003, T1059.005, T1059.006, T1059.007, T1106, T1053.005, T1547.001, T1543.003, T1574.002, T1546.015, T1068, T1055, T1134, T1027, T1027.002, T1036, T1070, T1140, T1218, T1553.002, T1562, T1003, T1056.001, T1552, T1021, T1550, T1570, T1560, T1074, T1071.001, T1573, T1090, T1095, T1102, T1041, T1567, T1657]
---

# Lazarus Group (HIDDEN COBRA) — Adversary Emulation Profile

Lazarus Group (MITRE ATT&CK **G0032**; also Diamond Sleet, Zinc, Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, Whois Team, Andariel/Stonefly subgroups) is North Korea's most prolific and versatile cyber threat actor, attributed to the Reconnaissance General Bureau (RGB). Active since at least 2009, Lazarus conducts financial theft (banks, cryptocurrency — estimated $3B+ stolen), espionage, and destructive attacks.

## Attribution & Motivation

- **Sponsor:** Democratic People's Republic of Korea (DPRK) — RGB (Reconnaissance General Bureau), Bureau 121.
- **Motivation:** **Financial** (sanctions evasion via cryptocurrency and bank theft — primary), **espionage** (defense, nuclear, aerospace), **destructive** (political retaliation). Revenue generation is the top priority.
- **Confidence:** **High** — FBI/CISA attribution, DOJ indictments, UN Panel of Experts reports, consistent TTPs across a decade.

## Targeting

- **Sectors:** Financial services (banks, SWIFT network), cryptocurrency exchanges/DeFi/bridges, defense/aerospace, nuclear energy, media/entertainment, software supply chain, blockchain developers.
- **Regions:** Global — South Korea (primary adversary), United States, Japan, Southeast Asia, Europe, Africa, Latin America (SWIFT heists).
- **Victim profile:** Organizations with transferable financial assets (crypto, SWIFT access) or defense/nuclear IP.

## Notable Campaigns

- **2014 — Sony Pictures Entertainment.** Destructive wiper attack + data theft/leak in retaliation for "The Interview" film.
- **2016 — Bangladesh Bank SWIFT heist.** $81M stolen via fraudulent SWIFT messages (attempted $951M). First major cyber bank heist.
- **2017 — WannaCry ransomware.** Global ransomware outbreak using EternalBlue (NSA exploit leak). Attributed to Lazarus by Five Eyes.
- **2017–2024 — Cryptocurrency theft spree.** Ronin Network ($620M), Harmony Horizon Bridge ($100M), Atomic Wallet ($100M+), Stake.com ($41M), CoinEx ($54M), and dozens more. Estimated $3B+ total.
- **2023–2024 — Supply-chain via npm/PyPI.** Trojanized packages targeting cryptocurrency developers. Social engineering developers via fake job offers on LinkedIn.
- **2024 — $1.5B Bybit exploit.** Largest single cryptocurrency theft attributed to Lazarus.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1566.001 / .002 / .003** — Spearphishing with malicious attachments (macro docs, ISO/IMG), phishing links, and via social media (LinkedIn fake recruiter campaigns — "Operation Dream Job").
- **T1189** — Watering hole attacks targeting specific industry sites.
- **T1190** — Exploit public-facing applications.
- **T1195.002** — Supply-chain compromise (trojanized npm/PyPI packages, 3CX Desktop App, JumpCloud).

### Execution
- **T1059.001 / .003 / .005 / .006 / .007** — PowerShell, cmd, VBScript, Python, JavaScript/Node.js.
- **T1106** — Native API calls for in-memory execution.

### Persistence
- **T1547.001** — Registry Run keys.
- **T1543.003** — Windows services.
- **T1574.002** — DLL side-loading (primary method).
- **T1546.015** — COM object hijacking.

### Privilege Escalation
- **T1068** — Kernel exploit (frequently zero-days or recent CVEs).
- **T1055** — Process injection (process hollowing, DLL injection, APC injection).

### Defense Evasion
- **T1027 / .002** — Obfuscation and software packing (Themida, VMProtect).
- **T1036** — Masquerading.
- **T1553.002** — Code signing with stolen certificates.
- **T1562** — Disable security tools and monitoring.
- **T1140** — Multi-layer decryption of payloads.

### Credential Access
- **T1003** — Credential dumping (LSASS, SAM, NTDS).
- **T1056.001** — Keylogging (custom keyloggers in multiple languages).
- **T1552** — Credentials in browser storage, cryptocurrency wallet files, SSH keys.

### Lateral Movement
- **T1021** — Remote services (RDP, SMB, SSH, VNC).
- **T1550** — Use alternate authentication material (tokens, hashes).

### Collection & Exfiltration
- **T1560** — Archive collected data.
- **T1041 / T1567** — Exfiltration over C2 and cloud storage.
- **T1657** — Financial theft (SWIFT manipulation, crypto transaction signing, smart contract exploitation).

### C2
- **T1071.001** — HTTPS C2.
- **T1095** — Custom TCP protocols.
- **T1090** — Multi-hop proxy chains.
- **T1102** — Web services (Slack, Telegram, cloud storage).

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **BLINDINGCAN / DTrack** | RAT | Full-featured remote access trojan |
| **COPPERHEDGE** | RAT | Modular RAT with proxy capabilities |
| **AppleJeus** | Trojan | Trojanized cryptocurrency trading applications |
| **ELECTRICFISH** | Tunneler | Custom tunneling protocol for data exfiltration |
| **ThreatNeedle** | Backdoor | Advanced backdoor for defense/aerospace targeting |
| **KANDYKORN** | macOS RAT | Full-featured macOS implant targeting crypto developers |
| **RustBucket** | macOS dropper | PDF viewer-themed macOS dropper |
| **Manuscript / BeaverTail** | Infostealer | Cross-platform infostealer targeting browser and crypto wallets |
| **HOPLIGHT** | Proxy | Custom proxy tool for traffic tunneling |
| **Destover** | Wiper | Destructive wiper (Sony Pictures attack) |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` (social engineering / CVE) → `c2` → `exploit` (lateral) → custom financial exfil
- **Tempo:** Variable. Social engineering campaigns are patient (weeks). Post-exploitation financial theft is rapid (hours).
- **Noise level:** Medium. Willing to use destructive tools if cornered or for political objectives.

### Phase Mapping
1. **Recon:** Identify cryptocurrency developers, DeFi project employees on LinkedIn/GitHub. Enumerate SWIFT-connected systems, exchange APIs, wallet infrastructure.
2. **Initial Access:** Fake recruiter social engineering (LinkedIn → WhatsApp → "coding challenge" with trojan). Supply-chain via trojanized npm/PyPI packages. Watering holes for industry-specific targeting.
3. **Persistence:** DLL side-loading with legitimate crypto tools. Registry persistence. COM hijacking for stealth.
4. **Privilege Escalation:** Custom kernel exploits (Lazarus invests in zero-days). Process injection for SYSTEM-level access.
5. **Financial Objective:** Identify hot wallets, signing keys, SWIFT terminals. Manipulate transactions. For DeFi: exploit smart contract logic or compromise signing keys.
6. **Laundering:** Funds moved through Tornado Cash, ChipMixer, Sinbad.io, chain-hopping (cross-blockchain transfers).

### Kill Chain Timing
- **Social Engineering → Initial Access:** 1-4 weeks
- **Initial Access → Internal Recon:** 1-3 days
- **Financial Theft Execution:** Minutes to hours (once positioned)
- **Total campaign:** 2-8 weeks

### EDR Evasion Notes
Lazarus uses sophisticated evasion: bring-your-own-vulnerable-driver (BYOVD) for kernel-level EDR bypass, in-memory execution, Themida/VMProtect packing, stolen code-signing certificates, DLL side-loading via trusted applications. They frequently use zero-day exploits for both initial access and privilege escalation.
