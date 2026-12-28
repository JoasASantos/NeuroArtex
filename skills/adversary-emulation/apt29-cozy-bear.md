---
name: apt29-cozy-bear
description: "APT29 (Cozy Bear / Midnight Blizzard / NOBELIUM / The Dukes) adversary emulation profile — Russia SVR, stealthy long-dwell espionage with cloud/identity focus."
metadata:
  subdomain: adversary-emulation
  tags: [apt29, cozy-bear, midnight-blizzard, nobelium, the-dukes, russia, svr, espionage, cloud, identity, G0016]
  mitre_attack: [T1595.002, T1589.001, T1598.003, T1566.001, T1566.002, T1566.003, T1190, T1195.002, T1199, T1133, T1078, T1078.004, T1059.001, T1059.003, T1059.009, T1053.005, T1547.001, T1098.001, T1098.002, T1098.003, T1098.005, T1136.003, T1556.007, T1068, T1484.002, T1027.006, T1027.002, T1036.005, T1070.004, T1070.006, T1218.011, T1620, T1003.003, T1003.006, T1110.003, T1558.003, T1606.001, T1606.002, T1528, T1621, T1649, T1087.004, T1526, T1069.002, T1021.001, T1021.006, T1550.001, T1550.002, T1114.002, T1530, T1560.001, T1071.001, T1071.004, T1573.002, T1090.004, T1568, T1102.002, T1041, T1567.002]
---

# APT29 (Cozy Bear, Midnight Blizzard) — Adversary Emulation Profile

APT29 (MITRE ATT&CK **G0016**; also tracked as Cozy Bear, Midnight Blizzard, NOBELIUM, The Dukes, CozyDuke, UNC2452, Dark Halo, NobleBaron) is attributed to Russia's Foreign Intelligence Service (SVR). Active since at least 2008, it is among the most operationally disciplined intrusion sets: patient, stealthy, long-dwell access against high-value strategic targets, and a sustained pivot toward cloud and identity-plane attacks.

## Attribution & Motivation

- **Sponsor:** Russian Federation — SVR (Sluzhba Vneshney Razvedki).
- **Motivation:** Strategic **espionage** — collection of foreign-policy, diplomatic, defense, and technology intelligence. Not financially motivated or destructive; the goal is durable, covert access and exfiltration.
- **Confidence:** **High** — consensus of multiple Five Eyes governments and independent vendors across 15+ years.

## Targeting

- **Sectors:** National governments, diplomatic missions, think tanks, defense, IT/MSPs/cloud providers, technology companies, healthcare/vaccine research.
- **Regions:** NATO and Western-aligned states, with emphasis on the United States, United Kingdom, and broader Europe.
- **Victim profile:** Organizations holding strategic intelligence. Frequently exploits trusted relationships (T1199) — compromising cloud providers and MSPs to reach downstream targets.

## Notable Campaigns

- **2008–2018 — "The Dukes" espionage.** Long-running campaigns using MiniDuke, CosmicDuke, CozyDuke, SeaDuke, HAMMERTOSS against Western governments and think tanks.
- **2015–2016 — DNC compromise.** Spearphishing-led intrusion alongside APT28.
- **2020 — COVID-19 vaccine targeting (WellMess/WellMail).** Exploiting edge appliance CVEs (Citrix, Pulse Secure, FortiGate, Zimbra) against vaccine research organizations.
- **2020–2021 — SolarWinds Orion supply-chain compromise (SUNBURST, C0024).** Trojanized Orion updates reached ~18,000 organizations; selective deployment of TEARDROP/RAINDROP for Cobalt Strike; Golden SAML for Microsoft 365 access.
- **2023 — JetBrains TeamCity exploitation (CVE-2023-42793).** GraphicalProton backdoor for supply-chain positioning.
- **2024 — Microsoft corporate email breach.** Password spray from residential proxies against a legacy test tenant → OAuth app abuse → Exchange Online mailbox access.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1566.001 / .002 / .003** — Spearphishing via attachment, link, and trusted service; HTML-smuggling lures (EnvyScout).
- **T1190** — Exploit public-facing applications (TeamCity CVE-2023-42793, edge appliance CVEs).
- **T1195.002** — Software supply-chain compromise (SolarWinds Orion).
- **T1199** — Trusted-relationship abuse (MSPs, cloud providers).
- **T1078.004** — Cloud accounts (compromised O365/Entra admins, dormant test tenants).
- **T1110.003** — Password spraying against cloud services from residential proxies.

### Execution
- **T1059.001 / .003 / .009** — PowerShell, cmd.exe, and Cloud API execution.
- **T1053.005** — Scheduled tasks.

### Persistence
- **T1098.001 / .002 / .003 / .005** — Cloud account manipulation: add credentials to service principals/OAuth apps, grant email-delegate permissions, register attacker devices.
- **T1136.003** — Create cloud accounts.
- **T1556.007** — Modify hybrid-identity authentication processes.
- **T1547.001** — Registry Run keys (traditional endpoints).

### Privilege Escalation
- **T1068** — Local privilege escalation exploits.
- **T1484.002** — Trust modification (domain trust abuse, federation manipulation).
- **T1606.001 / .002** — Forge web credentials: **Golden SAML** and Golden Ticket.

### Defense Evasion
- **T1027.002 / .006** — Software packing and HTML smuggling.
- **T1036.005** — Match legitimate names and locations.
- **T1070.004 / .006** — File deletion and timestomping.
- **T1620** — Reflective code loading.
- APT29 is exceptionally disciplined about indicator removal and anti-forensic tradecraft.

### Credential Access
- **T1003.003 / .006** — NTDS.dit and DCSync.
- **T1558.003** — Kerberoasting.
- **T1528** — Steal application access tokens (OAuth tokens).
- **T1621** — MFA request generation (MFA fatigue/bombing).
- **T1649** — Steal or forge authentication certificates (ADCS abuse).

### Lateral Movement
- **T1021.001 / .006** — RDP and WinRM.
- **T1550.001 / .002** — Application access token reuse and Pass the Hash.

### Collection & Exfiltration
- **T1114.002** — Remote email collection (Exchange Online, delegated access).
- **T1530** — Data from cloud storage.
- **T1560.001** — Archive collected data.
- **T1041 / T1567.002** — Exfiltration over C2 and to cloud storage.

### Command & Control
- **T1071.001 / .004** — HTTPS and DNS C2.
- **T1573.002** — Asymmetric crypto for encryption.
- **T1090.004** — Domain fronting.
- **T1568** — Dynamic resolution (DGA, fast flux).
- **T1102.002** — Bidirectional web service C2 (Notion, Trello, Slack, OneDrive).

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **SUNBURST** | Backdoor | Trojanized SolarWinds DLL; DGA-based DNS C2 |
| **TEARDROP / RAINDROP** | Loader | In-memory Cobalt Strike loader; different delivery chains |
| **EnvyScout** | Dropper | HTML smuggling attachment that drops ISO/IMG payloads |
| **BoomBox** | Downloader | Downloads payloads from Dropbox |
| **NativeZone / VaporRage** | Shellcode loader | Loads Cobalt Strike via DLL side-loading |
| **MagicWeb** | Persistence | Backdoored AD FS DLL for persistent token forging |
| **FoggyWeb** | Exfil | Exfiltrates AD FS token-signing certificate |
| **GraphicalProton** | Backdoor | C2 via Microsoft Graph API (OneDrive, SharePoint) |
| **WellMess / WellMail** | RAT | Go/ELF-based implants for Linux targets |
| **HAMMERTOSS** | C2 channel | Twitter-based C2 with steganography |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` → `c2` → `exploit` (identity plane) → `exfil`
- **Tempo:** Slow and deliberate. APT29 spends weeks in reconnaissance and months in dwell.
- **Noise level:** Very low. Minimize scanning, use residential proxies, avoid mass exploitation.

### Phase Mapping
1. **Recon:** Enumerate cloud services (Azure AD, O365 tenants). Identify MSPs and trusted relationships. Map OAuth apps and service principals.
2. **Initial Access:** Password spray against cloud accounts from residential proxies. Target dormant/test accounts lacking MFA. Alternatively, spearphish high-value targets with HTML-smuggling attachments.
3. **Persistence:** Add credentials to OAuth apps. Register attacker device in Entra ID. Modify federation trust for Golden SAML capability.
4. **Privilege Escalation:** OAuth app permission abuse → Exchange Online full_access_as_app. ADCS certificate theft (ESC1-ESC8). Golden SAML for arbitrary token forging.
5. **Lateral Movement:** OAuth token reuse across cloud services. Move from cloud to on-prem via hybrid identity. VPN/RDP with legitimate credentials.
6. **Collection:** Email collection via EWS/Graph API. Cloud storage enumeration (SharePoint, OneDrive, S3). Target foreign policy, intelligence, and defense content.
7. **Exfil:** Exfiltrate via C2 (HTTPS with domain fronting) or to attacker-controlled cloud storage. Small, encrypted batches.

### Kill Chain Timing
- **Initial Access → First C2:** 1-7 days (patient reconnaissance)
- **C2 → Cloud Persistence:** 1-4 weeks
- **Persistence → Full Collection:** 1-6 months
- **Active dwell time:** 6-18 months typical

### Key Differentiators from APT28
- APT29 prioritizes stealth over speed; APT28 prioritizes speed over stealth.
- APT29 heavily targets cloud/identity plane; APT28 focuses on endpoint/network.
- APT29 uses supply-chain and trusted-relationship access; APT28 prefers direct exploitation and phishing.
- APT29 C2 uses legitimate cloud services (Graph API, Notion); APT28 uses traditional infrastructure.

### EDR Evasion Notes
APT29 invests heavily in evasion: in-memory execution, reflective loading, custom packers, DLL side-loading with legitimate signed binaries, timestomping, and meticulous indicator cleanup. Assumes endpoint monitoring and operates accordingly. When possible, operates entirely in the cloud plane where traditional EDR has no visibility.
