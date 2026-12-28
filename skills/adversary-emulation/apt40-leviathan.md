---
name: apt40-leviathan
description: "APT40 (Leviathan / Gingham Typhoon / TEMP.Periscope / TEMP.Jumper / Bronze Mohawk / Gadolinium) adversary emulation profile — China MSS Hainan, maritime and defense-focused espionage."
metadata:
  subdomain: adversary-emulation
  tags: [apt40, leviathan, gingham-typhoon, china, mss, hainan, maritime, defense, espionage, G0065]
  mitre_attack: [T1595, T1589, T1566.001, T1566.002, T1190, T1133, T1078, T1059.001, T1059.003, T1059.006, T1047, T1053.005, T1547.001, T1543.003, T1574.002, T1068, T1055, T1027, T1036, T1070, T1218, T1562, T1003, T1110, T1552, T1021, T1550.002, T1570, T1560, T1074, T1071.001, T1573, T1090, T1095, T1041, T1567]
---

# APT40 (Leviathan, Gingham Typhoon) — Adversary Emulation Profile

APT40 (MITRE ATT&CK **G0065**; also Leviathan, Gingham Typhoon, TEMP.Periscope, TEMP.Jumper, Bronze Mohawk, Gadolinium, Kryptonite Panda) is a Chinese state-sponsored group attributed to the **MSS Hainan State Security Department** (HSSD), specifically the Hainan Xiandun Technology Development Company. Active since at least 2009, APT40 specializes in maritime, defense, aviation, and technology espionage supporting China's naval modernization and territorial claims in the South China Sea. DOJ indictment in July 2021 named four MSS officers.

## Attribution & Motivation

- **Sponsor:** PRC — MSS, Hainan State Security Department.
- **Motivation:** **Espionage** — naval technology, submarine/ship design, maritime logistics, defense R&D, aerospace, university research, regional political intelligence (South China Sea disputes).
- **Confidence:** **High** — DOJ indictment (July 2021), joint Five Eyes advisory (July 2024), ASD/ACSC leading attribution.

## Targeting

- **Sectors:** Defense (naval, aviation, aerospace), maritime/shipping, government, universities/research, technology, healthcare, telecommunications.
- **Regions:** Southeast Asia (Cambodia, Malaysia, Philippines — South China Sea claimants), United States, Europe, Australia.

## Notable Campaigns

- **2017–2018 — TEMP.Periscope maritime targeting.** Compromised maritime engineering firms, shipbuilders, and defense contractors to steal submarine and naval vessel design data.
- **2020 — COVID-19 related targeting.** Exploitation of internet-facing vulnerabilities to access healthcare and vaccine research.
- **2021–2024 — SOHO router exploitation.** Australian Signals Directorate detailed APT40's rapid exploitation of SOHO devices for operational relay boxes (ORBs), similar to Volt Typhoon's approach.
- **2024 — Five Eyes joint advisory (AA24-190A).** Detailed APT40's current TTPs including rapid CVE weaponization (exploiting new vulns within hours of disclosure) and SOHO device compromise for C2 proxying.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1190** — Exploit public-facing applications. APT40 is exceptionally fast at weaponizing newly disclosed CVEs, particularly targeting internet-facing appliances (Atlassian Confluence, Microsoft Exchange, Log4j, Citrix).
- **T1566.001 / .002** — Spearphishing with attachments and links. Maritime/defense-themed lures.
- **T1133** — VPN and remote access exploitation.

### Execution & Persistence
- **T1059.001 / .003 / .006** — PowerShell, cmd, Python.
- **T1047** — WMI.
- **T1547.001** — Registry persistence.
- **T1543.003** — Windows services.
- **T1574.002** — DLL side-loading.

### Credential Access & Lateral Movement
- **T1003** — Credential dumping.
- **T1110** — Password spraying.
- **T1021** — Remote services (RDP, SMB, SSH).
- **T1550.002** — Pass the Hash.

### C2
- **T1071.001** — HTTPS C2 through compromised SOHO routers.
- **T1090** — ORB networks (compromised SOHO routers as proxies).
- **T1095** — Custom protocols.

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **ScanBox** | Recon framework | JavaScript-based watering hole recon framework |
| **AIRBREAK** | Backdoor | JavaScript backdoor using cloud C2 |
| **MURKYTOP** | Recon | Command-line lateral movement/recon tool |
| **China Chopper** | Webshell | Standard Chinese APT webshell |
| **BADFLICK** | Backdoor | Custom backdoor with C2 rotation |
| **PHOTO** | Backdoor | DLL-based backdoor with encrypted C2 |
| **SoftCell** | Framework | For telecom targeting |
| **PlugX / ShadowPad** | RAT | Shared Chinese APT tools |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` (CVE, rapid) → `c2` (via SOHO) → lateral → collect (maritime/defense IP) → `exfil`
- **Tempo:** Fast initial exploitation (hours for new CVEs), then patient collection.
- **Noise level:** Medium. Mass scanning for CVEs, then targeted post-exploitation.

### Phase Mapping
1. **Recon:** Scan for internet-facing vulnerabilities on maritime/defense targets. Identify SOHO routers for C2 proxying.
2. **Initial Access:** Exploit CVE within hours of disclosure. Target Confluence, Exchange, edge appliances. Deploy webshell immediately.
3. **Establish ORB:** Compromise SOHO routers (end-of-life preferred) for C2 proxy network.
4. **Lateral Movement:** Target engineering workstations, source code repos, design databases (ship/submarine CAD files, missile systems, radar designs).
5. **Collection:** Defense R&D documents, naval vessel designs, maritime logistics data, university research.
6. **Exfil:** Through ORB network to attacker infrastructure.

### Kill Chain Timing
- **CVE Disclosure → Exploitation:** Hours (APT40 among the fastest alongside APT41)
- **Exploitation → Persistence:** 1-2 days
- **Lateral → Collection:** 1-4 weeks
- **Dwell time:** Weeks to months
