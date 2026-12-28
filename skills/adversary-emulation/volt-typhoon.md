---
name: volt-typhoon
description: "Volt Typhoon (Vanguard Panda / Bronze Silhouette / DEV-0391 / Insidious Taurus) adversary emulation profile — China-linked, living-off-the-land pre-positioning in U.S. critical infrastructure."
metadata:
  subdomain: adversary-emulation
  tags: [volt-typhoon, vanguard-panda, china, critical-infrastructure, lotl, living-off-the-land, pre-positioning, G1017]
  mitre_attack: [T1190, T1133, T1078, T1059.001, T1059.003, T1047, T1053.005, T1136.001, T1098, T1078.002, T1078.003, T1027, T1036, T1070.001, T1070.003, T1070.004, T1218, T1562.001, T1003.001, T1003.003, T1110, T1557, T1552.001, T1021.001, T1021.002, T1021.004, T1550.002, T1049, T1016, T1033, T1082, T1083, T1071.001, T1090.001, T1090.002, T1095, T1041]
---

# Volt Typhoon (Vanguard Panda) — Adversary Emulation Profile

Volt Typhoon (MITRE ATT&CK **G1017**; also Vanguard Panda, Bronze Silhouette, DEV-0391, Insidious Taurus) is a Chinese state-sponsored group focused on **pre-positioning** for potential disruptive or destructive operations against U.S. critical infrastructure. First publicly disclosed in May 2023 by Microsoft and subsequently detailed in joint CISA/FBI/NSA advisories, Volt Typhoon is distinguished by its almost exclusive use of **living-off-the-land (LOTL)** techniques, avoiding custom malware to blend with normal administrative activity.

## Attribution & Motivation

- **Sponsor:** People's Republic of China — PLA or MSS (specific unit undisclosed).
- **Motivation:** Strategic **pre-positioning** — establishing persistent access to critical infrastructure networks that could be leveraged for disruption during a geopolitical crisis (e.g., Taiwan Strait conflict). NOT espionage collection or financial gain.
- **Confidence:** **High** — joint attribution by Five Eyes (CISA AA24-038A, Microsoft, ODNI Annual Threat Assessment 2024).

## Targeting

- **Sectors:** Communications, energy, transportation, water/wastewater, defense industrial base, IT services, maritime/ports, government.
- **Regions:** United States (primary), Guam (strategic military staging area), U.S. territories, allied Pacific nations.
- **Victim profile:** Organizations operating critical infrastructure where disruption would impede U.S. military logistics and power projection in the Pacific theater.

## Notable Campaigns

- **2021–2023 — SOHO router botnet (KV Botnet).** Compromised hundreds of end-of-life Cisco, NETGEAR, and Fortinet SOHO routers to proxy C2 traffic. FBI disrupted in January 2024.
- **2023 — Guam critical infrastructure.** Microsoft disclosed Volt Typhoon targeting communications, manufacturing, utility, transportation, construction, maritime, and government sectors in Guam and the U.S. mainland.
- **2023–2024 — Multi-sector critical infrastructure access.** CISA confirmed Volt Typhoon maintained access to some U.S. critical infrastructure networks for "at least five years" (CISA AA24-038A).

## TTPs by ATT&CK Tactic

### Initial Access
- **T1190** — Exploit public-facing applications: Fortinet FortiGuard (CVE-2023-27997), Zoho ManageEngine (CVE-2021-40539), Ivanti Connect Secure, Microsoft Exchange.
- **T1133** — VPN and remote access exploitation.
- **T1078** — Valid accounts (compromised credentials, often from SOHO router exploitation).

### Execution (LOLBins exclusively)
- **T1059.001** — PowerShell (rarely, with heavy obfuscation).
- **T1059.003** — cmd.exe for all command execution.
- **T1047** — wmic.exe for system information and remote execution.
- **T1053.005** — schtasks.exe for persistence and execution.

### Persistence
- **T1136.001** — Create local accounts.
- **T1098** — Account manipulation (add to privileged groups).
- **T1078.002 / .003** — Maintain access via domain and local accounts.
- No custom malware for persistence — relies entirely on legitimate credentials and accounts.

### Defense Evasion (LOL-centric)
- **T1027** — Command obfuscation (environmental variable substitution).
- **T1036** — Masquerading (legitimate admin tool filenames).
- **T1070.001 / .003 / .004** — Clear Windows Event Logs, clear command history, delete files.
- **T1218** — Signed binary proxy execution (ntdsutil, ldifde, nltest).
- **T1562.001** — Disable security logging and Windows Defender.
- Primary evasion is LOTL itself: no custom malware means no signatures to detect.

### Credential Access
- **T1003.001 / .003** — LSASS memory (comsvcs.dll MiniDump), NTDS.dit (ntdsutil).
- **T1110** — Password spraying against admin interfaces.
- **T1557** — LLMNR/NBNS poisoning.
- **T1552.001** — Credentials in files and scripts.

### Discovery (extensive)
- **T1049** — System network connections (netstat).
- **T1016** — System network configuration (ipconfig, route print).
- **T1033** — System owner/user discovery (whoami, query user).
- **T1082** — System information (systeminfo, ver).
- **T1083** — File and directory discovery.

### Lateral Movement
- **T1021.001 / .002 / .004** — RDP, SMB, SSH using compromised credentials.
- **T1550.002** — Pass the Hash.

### C2
- **T1071.001** — HTTPS to compromised SOHO routers (C2 proxy).
- **T1090.001 / .002** — Internal and external proxy via compromised network devices.
- **T1095** — Custom non-application-layer protocol through SOHO routers.
- No custom C2 implants — all traffic routed through compromised SOHO routers acting as ORBs (Operational Relay Boxes).

## LOLBins Arsenal

Volt Typhoon's entire operational toolkit consists of built-in Windows commands:

| Tool | Purpose |
|------|---------|
| `cmd.exe` | Primary shell |
| `wmic` | WMI queries, system enumeration, remote execution |
| `ntdsutil` | NTDS.dit extraction for offline credential cracking |
| `netsh` | Firewall rules, port forwarding, proxy configuration |
| `netstat` | Network connection enumeration |
| `ipconfig` / `route` | Network configuration discovery |
| `systeminfo` | OS and patch enumeration |
| `nltest` | Domain trust enumeration |
| `ldifde` | LDAP export for AD reconnaissance |
| `csvde` | AD object export |
| `dnscmd` | DNS enumeration and modification |
| `reg` | Registry queries and modification |
| `schtasks` | Scheduled task creation for persistence |
| `net` / `net1` | User/group/share enumeration, account creation |
| `comsvcs.dll` | LSASS memory dump via rundll32 |
| `certutil` | File download and base64 decode |
| `PowerShell` | Used sparingly, constrained language mode compatible |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` (CVE on edge device) → `c2` (via SOHO proxy) → discovery → credential harvest → lateral → persist
- **Tempo:** Very slow and deliberate. Months of quiet access. No rapid exploitation chains.
- **Noise level:** Minimal. LOTL only. Zero custom malware. Zero file drops. Zero unusual network signatures.

### Phase Mapping
1. **Recon:** Identify internet-facing edge devices (Fortinet, Ivanti, Zoho). Scan for SOHO routers that could serve as C2 proxies (end-of-life Cisco, NETGEAR).
2. **Initial Access:** Exploit edge device CVE. Establish access via valid credentials. All traffic proxied through compromised SOHO routers — never direct connections.
3. **Discovery:** Extensive use of LOLBins for network mapping. Enumerate AD (nltest, ldifde), network topology, and OT/ICS network segments. Map trust relationships.
4. **Credential Harvest:** comsvcs.dll MiniDump for LSASS. ntdsutil for NTDS.dit. No Mimikatz or external tools.
5. **Lateral Movement:** RDP and SMB with legitimate credentials only. No PtH tools — use native Windows capabilities. Target OT/ICS network jump hosts.
6. **Persistence:** Create local admin accounts. Add to Domain Admins if possible. No implants, no scheduled tasks with malicious payloads, no registry modifications beyond necessary.
7. **Maintain Access:** Quietly maintain credentials. Periodically validate access. Do not exfiltrate large data volumes. The objective is persistent access, not data theft.

### Kill Chain Timing
- **Exploitation → Initial Shell:** Minutes to hours
- **Discovery Phase:** 1-4 weeks (very thorough, very quiet)
- **Full Persistence:** 1-3 months
- **Dwell time:** Months to years (confirmed 5+ years in some cases)

### Critical Emulation Rules
1. **ZERO custom malware.** If you need a capability, find a LOLBin. If no LOLBin exists, skip the technique.
2. **ALL C2 through compromised network devices.** Never connect directly to attacker infrastructure.
3. **Clear logs after every action.** wevtutil cl Security, wevtutil cl System.
4. **No lateral tool transfer.** Don't copy files between hosts. Use remote execution via native tools.
5. **Prioritize OT/ICS network discovery.** Map SCADA systems, PLCs, and engineering workstations — but do NOT interact with them directly.

### EDR Evasion Notes
Volt Typhoon's approach is the ultimate EDR evasion: they don't use anything for EDR to detect. No malware, no process injection, no suspicious binaries. Detection depends entirely on behavioral analytics — anomalous use of LOLBins, unusual account activity, irregular login patterns. This makes them extremely difficult to detect with signature-based tools and requires advanced behavioral/UEBA detection.
