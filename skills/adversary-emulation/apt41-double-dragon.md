---
name: apt41-double-dragon
description: "APT41 (Double Dragon / Wicked Panda / Barium / Winnti) adversary emulation profile — China-linked dual-purpose espionage and financially motivated intrusions."
metadata:
  subdomain: adversary-emulation
  tags: [apt41, double-dragon, wicked-panda, barium, winnti, china, espionage, financial, supply-chain, G0096]
  mitre_attack: [T1595.002, T1592, T1566.001, T1190, T1195.002, T1199, T1078, T1059.001, T1059.003, T1059.006, T1047, T1053.005, T1547.001, T1543.003, T1546.008, T1574.001, T1574.002, T1068, T1055, T1134, T1027, T1036, T1070, T1140, T1218, T1562.001, T1003.001, T1003.003, T1003.006, T1558.003, T1552, T1021.001, T1021.002, T1021.004, T1550.002, T1570, T1560, T1074, T1071.001, T1573, T1090, T1095, T1041, T1567]
---

# APT41 (Double Dragon, Wicked Panda) — Adversary Emulation Profile

APT41 (MITRE ATT&CK **G0096**; also tracked as Double Dragon, Wicked Panda, Barium, Winnti, Blackfly, Earth Baku, SparklingGoblin) is a prolific Chinese state-sponsored group unique in conducting both espionage operations aligned with China's national interests and financially motivated intrusions (gaming industry, cryptocurrency). Active since at least 2012, it is among the most technically versatile threat actors, with a vast arsenal of custom tooling and consistent supply-chain compromise capabilities.

## Attribution & Motivation

- **Sponsor:** People's Republic of China — MSS (Ministry of State Security) linked, possibly Chengdu-based contractors. Five DOJ indictments (2019, 2020) named Chinese nationals.
- **Motivation:** Dual-purpose: state-directed **espionage** (healthcare, telecom, technology, media, government) and **financial crime** (gaming companies, cryptocurrency exchanges, ransomware).
- **Confidence:** **High** — DOJ indictments, FireEye/Mandiant detailed reporting, consistent tooling overlap.

## Targeting

- **Sectors:** Healthcare/pharmaceutical, telecommunications, technology, video gaming, higher education, travel, news/media, government, cryptocurrency, manufacturing.
- **Regions:** Global — United States, Europe, Asia-Pacific, India, Japan, South Korea. Gaming targets concentrated in East and Southeast Asia.
- **Victim profile:** Organizations holding valuable IP (trade secrets, R&D data, source code), personal data at scale, or financial assets (in-game currencies, cryptocurrency).

## Notable Campaigns

- **2012–2019 — Winnti supply-chain attacks.** Trojanized gaming software (CCleaner/Avast supply chain, ASUS Live Update, Netsarang). Used code-signing certificates stolen from gaming companies.
- **2019–2020 — Global Citrix/Cisco/Zoho exploitation.** Mass exploitation of CVE-2019-19781 (Citrix), CVE-2020-10189 (Zoho ManageEngine), and Cisco router vulnerabilities across dozens of countries in a matter of weeks.
- **2020 — COVID-19 related targeting.** Exploitation of Pulse Secure VPN vulnerabilities to target healthcare, pharmaceutical, and government organizations.
- **2021–2022 — USAHerds / Log4j exploitation.** Exploitation of USAHerds zero-day (CVE-2021-44207) and Log4Shell (CVE-2021-44228) targeting U.S. state government networks.
- **2022–2024 — KeyPlug Linux backdoor campaigns.** Persistent targeting of telecommunications and government with the cross-platform KeyPlug backdoor.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1190** — Exploit public-facing applications: Citrix ADC, Zoho ManageEngine, Microsoft Exchange (ProxyLogon), Log4j, Pulse Secure VPN. APT41 is exceptionally fast at weaponizing newly disclosed CVEs.
- **T1195.002** — Software supply-chain compromise: trojanized build systems, stolen code-signing certificates.
- **T1566.001** — Spearphishing with malicious attachments.
- **T1199** — Trusted relationship abuse (MSPs, software vendors).
- **T1078** — Valid accounts from credential harvesting.

### Execution
- **T1059.001 / .003 / .006** — PowerShell, cmd.exe, Python.
- **T1047** — WMI for remote execution.
- **T1053.005** — Scheduled tasks.

### Persistence
- **T1547.001** — Registry Run keys.
- **T1543.003** — Windows services.
- **T1546.008** — Accessibility features (sethc.exe, utilman.exe backdoor).
- **T1574.001 / .002** — DLL search order hijacking and DLL side-loading (primary persistence method).

### Privilege Escalation
- **T1068** — Exploitation of local CVEs for privilege escalation.
- **T1055** — Process injection (various techniques including process hollowing).
- **T1134** — Access token manipulation.

### Defense Evasion
- **T1027** — Obfuscation (VMProtect, Themida, custom packers).
- **T1036** — Masquerading with legitimate filenames.
- **T1140** — Deobfuscate/decode files.
- **T1218** — Signed binary proxy execution (msiexec, rundll32).
- **T1562.001** — Disable security tools.
- Extensive use of stolen code-signing certificates from compromised companies.

### Credential Access
- **T1003.001 / .003 / .006** — LSASS, NTDS.dit, DCSync.
- **T1558.003** — Kerberoasting.
- **T1552** — Credentials from files, registries, and password managers.

### Lateral Movement
- **T1021.001 / .002 / .004** — RDP, SMB, SSH.
- **T1550.002** — Pass the Hash.
- **T1570** — Lateral tool transfer.

### C2
- **T1071.001** — HTTPS C2.
- **T1095** — Non-application layer protocol (custom TCP/UDP).
- **T1090** — Multi-layer proxy chains and jump hosts.
- **T1573** — Encrypted channels (custom and standard TLS).

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **Winnti** | RAT/Rootkit | Modular backdoor with kernel rootkit; shared across Chinese groups |
| **ShadowPad** | Modular RAT | Successor to PlugX; modular C2, encrypted comms; widely shared |
| **KeyPlug** | Backdoor | Cross-platform (Windows/Linux) backdoor with multiple C2 protocols |
| **DEADEYE** | Dropper | Multi-stage dropper with anti-analysis |
| **Cobalt Strike** | C2 | Heavily used with customized Malleable C2 profiles |
| **DUSTPAN** | Dropper | In-memory dropper for Cobalt Strike Beacon |
| **DUSTTRAP** | Plugin framework | Multi-stage plugin framework with encrypted C2 |
| **LOWKEY** | Backdoor | Passive backdoor for IIS servers, listens on existing port |
| **CROSSWALK** | Backdoor | Modular shellcode-based backdoor |
| **LIFEPROOF** | Rootkit | Windows kernel rootkit for hiding processes and files |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` (CVE) → `c2` → `exploit` (lateral + privesc) → `exfil`
- **Tempo:** Fast initial exploitation, then methodical lateral movement. APT41 races to exploit new CVEs within hours of disclosure.
- **Noise level:** Variable. Initial exploitation is noisy (mass scanning); post-exploitation is stealthy.

### Phase Mapping
1. **Recon:** Scan for internet-facing vulnerable services. Prioritize recently disclosed CVEs. Check for supply-chain relationships.
2. **Initial Access:** Exploit CVEs on public-facing applications (top priority). Fallback to spearphishing or supply-chain if no vulns found.
3. **Persistence:** DLL side-loading with legitimate signed binaries. Accessibility features backdoor for emergency re-entry. Windows service creation.
4. **Privilege Escalation:** Local kernel exploit → credential dumping → DCSync. Fast chain.
5. **Lateral Movement:** RDP with harvested creds, SMB for tool distribution, SSH for Linux hosts. Target domain controllers, database servers, source code repos.
6. **Collection:** Source code repositories, R&D documents, PII databases, certificate stores, cryptocurrency wallets.
7. **Exfil:** Encrypted archives over HTTPS C2, staged through intermediate jump hosts.

### Kill Chain Timing
- **CVE Disclosure → Weaponization:** Hours to days (APT41 is among the fastest)
- **Initial Access → Lateral Movement:** 1-3 days
- **Lateral → Domain Admin:** 2-7 days
- **Full operation:** 2-6 weeks typical

### EDR Evasion Notes
APT41 uses sophisticated evasion: VMProtect/Themida packing, stolen code-signing certificates, DLL side-loading via legitimate executables, in-memory payload execution, and kernel rootkits. They adapt tooling per target environment and have demonstrated ability to bypass major EDR solutions.
