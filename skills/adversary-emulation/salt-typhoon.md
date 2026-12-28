---
name: salt-typhoon
description: "Salt Typhoon (GhostEmperor / FamousSparrow / Earth Estries / UNC2286) adversary emulation profile — China-linked telecom-targeting espionage group."
metadata:
  subdomain: adversary-emulation
  tags: [salt-typhoon, ghostemperor, famousSparrow, earth-estries, china, telecom, espionage, lawful-intercept]
  mitre_attack: [T1190, T1133, T1078, T1059.001, T1059.003, T1047, T1053.005, T1547.001, T1543.003, T1574.002, T1068, T1055, T1027, T1036, T1070, T1562, T1003, T1552, T1557, T1021, T1550.002, T1570, T1560, T1074, T1071.001, T1573, T1090, T1095, T1041]
---

# Salt Typhoon (GhostEmperor) — Adversary Emulation Profile

Salt Typhoon is a Chinese state-sponsored cyber-espionage group that gained widespread attention in late 2024 when it was revealed to have compromised major U.S. telecommunications providers (AT&T, Verizon, T-Mobile, Lumen/CenturyLink, and others), gaining access to lawful intercept (CALEA) systems and call detail records of millions of Americans, including senior U.S. government officials and presidential campaign staff.

## Attribution & Motivation

- **Sponsor:** People's Republic of China — MSS (Ministry of State Security).
- **Motivation:** Strategic signals intelligence **espionage** — accessing telecommunications infrastructure for surveillance of targets of interest, including government officials, intelligence operatives, and political figures.
- **Confidence:** **High** — FBI, CISA, and NSA joint attribution; White House confirmation; Congressional briefings.

## Targeting

- **Sectors:** Telecommunications, ISPs, managed service providers, government (via telecom access), hospitality (for proximity intelligence).
- **Regions:** United States (primary), Southeast Asia, Europe, Middle East, Africa.
- **Victim profile:** Telecom providers with access to call metadata, SMS content, lawful intercept systems (CALEA), and routing infrastructure.

## Notable Campaigns

- **2024 — U.S. telecom breach.** Compromised AT&T, Verizon, T-Mobile, Lumen Technologies, and at least 5 other U.S. telecoms. Accessed CALEA lawful intercept systems, call detail records (CDRs), and potentially live call/SMS content. Targets included senior U.S. government officials and 2024 presidential campaign staff.
- **2021–2023 — Southeast Asian telecom operations.** Targeted telecom providers in the Philippines, Thailand, Vietnam, and Indonesia using GhostEmperor rootkit and Demodex driver.
- **2023 — Hotel/hospitality targeting.** FamousSparrow cluster targeting hotels for proximity intelligence collection (WiFi interception of government travelers).

## TTPs by ATT&CK Tactic

### Initial Access
- **T1190** — Exploit public-facing applications: Cisco IOS XE (CVE-2023-20198/20273), Microsoft Exchange (ProxyLogon/ProxyShell), Fortinet FortiOS, Ivanti appliances.
- **T1133** — Compromise VPN and remote management interfaces.
- **T1078** — Valid accounts from credential harvesting or brute force.

### Execution & Persistence
- **T1059.001 / .003** — PowerShell and cmd.
- **T1047** — WMI.
- **T1543.003** — Windows services.
- **T1574.002** — DLL side-loading.
- **T1547.001** — Registry persistence.
- Custom kernel-mode rootkit (Demodex) for deep persistence on Windows systems.

### Privilege Escalation
- **T1068** — Kernel exploits (including zero-days for Windows kernel).
- **T1055** — Process injection for SYSTEM access.

### Defense Evasion
- **T1027** — Obfuscation and packing.
- **T1562** — Disable security tools.
- **T1070** — Indicator removal.
- Kernel rootkit hides processes, files, network connections, and registry keys.

### Credential Access & Lateral Movement
- **T1003** — Credential dumping targeting telecom-specific accounts (network management, lawful intercept admin).
- **T1557** — Network interception capabilities within telecom networks.
- **T1021** — Remote services using telecom admin credentials.
- **T1550.002** — Pass the Hash.

### Collection (Telecom-Specific)
- **CALEA intercept access** — Reading and potentially modifying lawful intercept configurations.
- **CDR harvesting** — Call detail records (who called whom, when, duration, cell tower).
- **SMS content** — Reading SMS messages transiting the network.
- **Network routing data** — BGP and signaling system (SS7/Diameter) data.
- **Voicemail systems** — Access to stored voicemail.

### C2
- **T1071.001** — HTTPS C2.
- **T1095** — Custom protocols tunneled through legitimate telecom management channels.
- **T1090** — Proxy chains through compromised telecom infrastructure.

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` (edge device CVE) → `c2` → credential harvest → pivot to telecom management plane → collect
- **Tempo:** Slow, persistent. Maintained access for months/years before detection.
- **Noise level:** Very low. Operations designed to blend with legitimate telecom administration.

### Phase Mapping
1. **Recon:** Enumerate telecom edge infrastructure: Cisco routers/switches, management interfaces, VPN gateways, Exchange servers. Identify CALEA/lawful intercept systems.
2. **Initial Access:** Exploit Cisco IOS XE or other network device CVE. Alternatively, target Exchange for email/credential access to admin accounts.
3. **Persistence:** Kernel rootkit on key management servers. Service creation with telecom-plausible names. Credential harvesting for long-term access.
4. **Pivot to Management Plane:** Identify and access network management systems (NMS), provisioning systems, lawful intercept platforms. These are the real targets.
5. **Collection:** CDR databases, lawful intercept configurations and content, subscriber data, routing tables. Target specific phone numbers/accounts of intelligence interest.
6. **Exfil:** Low and slow over encrypted channels. Small batches to avoid volume-based detection.

### Key Differentiators
- **Target is infrastructure, not endpoints.** Focus on network devices, not user workstations.
- **Persistence in network layer.** Rootkits on management servers, not user machines.
- **Collection is network-level.** CDRs, intercepts, routing — not files and emails.

### Kill Chain Timing
- **Exploitation → Network Access:** Hours to days
- **Network → Management Plane:** 1-4 weeks
- **Management → CALEA/CDR Access:** 2-8 weeks
- **Dwell time:** Months to years
