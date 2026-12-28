---
name: apt28-fancy-bear
description: "APT28 (Fancy Bear / Forest Blizzard / Sofacy / Pawn Storm / Strontium / Sednit) adversary emulation profile — Russia GRU Unit 26165, destructive + espionage operations."
metadata:
  subdomain: adversary-emulation
  tags: [apt28, fancy-bear, russia, gru, espionage, destructive, forest-blizzard, sofacy, strontium, sednit, G0007]
  mitre_attack: [T1583.001, T1583.006, T1589.001, T1589.002, T1590.005, T1595.002, T1598.003, T1566.001, T1566.002, T1190, T1133, T1078, T1059.001, T1059.003, T1059.005, T1047, T1053.005, T1547.001, T1547.009, T1543.003, T1098, T1136, T1068, T1548.002, T1134, T1027, T1027.002, T1036, T1070.004, T1070.006, T1218.011, T1553, T1562.001, T1003.001, T1003.003, T1003.006, T1110, T1557, T1558.003, T1552.001, T1021.001, T1021.002, T1021.006, T1550.002, T1570, T1560.001, T1074.001, T1119, T1071.001, T1071.004, T1573.002, T1090.002, T1090.003, T1102, T1041, T1567]
---

# APT28 (Fancy Bear, Forest Blizzard) — Adversary Emulation Profile

APT28 (MITRE ATT&CK **G0007**; also tracked as Fancy Bear, Forest Blizzard, Sofacy, Pawn Storm, Strontium, Sednit, Iron Twilight, Tsar Team, TG-4127) is a Russian state-sponsored cyber-espionage and destructive operations group attributed to Russia's Main Intelligence Directorate of the General Staff (GRU), specifically **Military Unit 26165** (85th Main Special Service Center / GTsSS). Active since at least 2004, it is among the most prolific and aggressive state-linked intrusion sets, combining espionage collection with information operations and occasional destructive attacks.

## Attribution & Motivation

- **Sponsor:** Russian Federation — GRU, Military Unit 26165.
- **Motivation:** Strategic military and political **espionage**, information operations supporting Russian geopolitical objectives, and occasional **destructive** operations. Unlike SVR-attributed APT29, APT28 operations are frequently noisy and fast-paced, prioritizing access and speed over long-dwell stealth.
- **Confidence:** **High** — multiple indictments by the U.S. DOJ (2018), attribution by Five Eyes governments, and consistent independent vendor analysis over 15+ years.

## Targeting

- **Sectors:** Government (defense, foreign affairs, military), political organizations and campaigns, media/journalists, international sporting bodies (WADA, IOC), think tanks, defense industry, energy, transportation, hospitality (for proximity attacks).
- **Regions:** NATO countries, Ukraine (primary), Georgia, Western Europe, Middle East; global when aligned with Russian strategic interests.
- **Victim profile:** Entities holding military intelligence, political intelligence, or information useful for Russian influence operations. Frequently targets email accounts of high-profile individuals for hack-and-leak operations.

## Notable Campaigns

- **2008 — Georgian conflict cyber operations.** Coordinated with the Russian military invasion of Georgia; DDoS and defacement of Georgian government websites.
- **2014–2016 — Democratic National Committee (DNC) / DCCC.** Spearphishing-led intrusion, credential harvesting, exfiltration of emails later leaked via DCLeaks and WikiLeaks. Led to 2018 DOJ indictment of 12 GRU officers.
- **2015 — German Bundestag breach.** Spearphishing → lateral movement → exfiltration of 16GB from parliamentary network. Attributed by German BfV.
- **2015–2016 — WADA / Anti-Doping agencies.** Credential phishing → theft and selective leak of athlete medical records ("Fancy Bears' Hack Team"). Retaliation for Russian athlete doping ban.
- **2017 — NotPetya adjacency.** While NotPetya is primarily attributed to Sandworm (GRU Unit 74455), APT28 operations provided supporting intelligence collection.
- **2018 — OPCW close-access operation (The Hague).** GRU officers traveled to The Hague to conduct a close-access WiFi attack against the Organisation for the Prohibition of Chemical Weapons. Disrupted by Dutch MIVD. Physical proximity attack using specialized WiFi equipment.
- **2023–2024 — Exploitation of Microsoft Outlook CVE-2023-23397.** NTLM relay via crafted calendar invites requiring no user interaction; targeted government, energy, transportation, and military across Europe and NATO.
- **2024 — Ubiquiti EdgeRouter botnet (Moobot).** FBI disrupted a GRU-operated botnet of compromised SOHO routers used for credential harvesting, proxying, and spearphishing infrastructure.

## TTPs by ATT&CK Tactic

### Resource Development
- **T1583.001 / .006** — Register domains and acquire web services for phishing infrastructure; rapid infrastructure rotation.
- **T1589.001 / .002** — Harvest target email addresses and employee details via LinkedIn, conference attendee lists, and organizational charts.
- **T1595.002** — Active scanning of internet-facing services for known CVEs (Exchange, Outlook, Cisco, Zimbra).

### Initial Access
- **T1566.001 / .002** — Spearphishing with malicious attachments (macro-laden Office docs, RTF exploits) and credential-harvesting links (fake Outlook/Google login pages).
- **T1190** — Exploit public-facing applications: CVE-2023-23397 (Outlook NTLM relay), CVE-2023-38831 (WinRAR), CVE-2023-23376 (Windows CLFS), Exchange ProxyShell/ProxyNotShell.
- **T1133** — VPN exploitation (Cisco ASA, FortiGate, Pulse Secure).
- **T1078** — Valid accounts obtained via credential harvesting or brute force.

### Execution
- **T1059.001 / .003 / .005** — PowerShell, cmd.exe, and VBScript for payload execution and C2.
- **T1047** — WMI for remote execution and lateral movement.
- **T1053.005** — Scheduled tasks for execution and persistence.

### Persistence
- **T1547.001** — Registry Run keys and Startup folder.
- **T1547.009** — Shortcut modification.
- **T1543.003** — Windows service creation for backdoor persistence.
- **T1098 / T1136** — Account manipulation and creation for persistent access.

### Privilege Escalation
- **T1068** — Exploitation of local privilege escalation CVEs (Windows kernel, CLFS driver).
- **T1548.002** — UAC bypass.
- **T1134** — Access token manipulation.

### Defense Evasion
- **T1027 / .002** — Obfuscated files, software packing (UPX, custom packers).
- **T1036** — Masquerading (legitimate-looking filenames and paths).
- **T1070.004 / .006** — File deletion and timestomping.
- **T1218.011** — Rundll32 for proxy execution.
- **T1562.001** — Disable security tools (AMSI bypass, ETW patching).

### Credential Access
- **T1003.001 / .003 / .006** — LSASS memory, NTDS.dit, and DCSync.
- **T1110** — Brute force / password spraying against webmail and VPN portals.
- **T1557** — LLMNR/NBT-NS poisoning and NTLM relay (Responder).
- **T1558.003** — Kerberoasting.
- **T1552.001** — Credentials in files and scripts.

### Lateral Movement
- **T1021.001 / .002 / .006** — RDP, SMB/Windows Admin Shares, WinRM.
- **T1550.002** — Pass the Hash.
- **T1570** — Lateral tool transfer via SMB shares.

### Collection
- **T1560.001** — Archive collected data (RAR, 7-Zip) before exfiltration.
- **T1074.001** — Local data staging.
- **T1119** — Automated collection scripts targeting specific file extensions.

### Exfiltration
- **T1041** — Exfiltration over C2 channel.
- **T1567** — Exfiltration to cloud storage and code repositories.

### Command & Control
- **T1071.001 / .004** — HTTP(S) and DNS-based C2.
- **T1573.002** — Asymmetric cryptography for C2 encryption.
- **T1090.002 / .003** — External proxy and multi-hop proxy (compromised routers, VPS).
- **T1102** — Web service (Google Drive, OneDrive, Dropbox) for C2.

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **X-Agent** (Sofacy) | RAT | Cross-platform (Win/Linux/iOS/Android) modular backdoor, keylogging, file collection |
| **XTunnel** | Tunneler | Encrypted tunnel through compromised hosts for network pivot |
| **Seduploader** | Downloader | First-stage dropper for reconnaissance and second-stage delivery |
| **Zebrocy** | Backdoor | Multi-language (Delphi, Go, C#, Python) recon and backdoor tool |
| **LoJax** | UEFI rootkit | First known UEFI rootkit in the wild (2018), survives OS reinstall |
| **Cannon** | Backdoor | Email-based C2 (POP3/SMTP), unique communication channel |
| **Skinnyboy** | Downloader | Lightweight first-stage used in 2021 campaigns |
| **GooseEgg** | Post-exploit | Exploits Windows Print Spooler (CVE-2022-38028) for privilege escalation |
| **Moobot** | Botnet | Modified Mirai variant deployed on Ubiquiti EdgeRouters |
| **HeadLace** | Backdoor | Multi-stage backdoor using legitimate cloud services for C2 (2023-2024) |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` → `c2` → `exploit` (lateral) → `exfil`
- **Tempo:** Fast. APT28 moves quickly after initial access; expect hours to days, not weeks.
- **Noise level:** Medium-high. APT28 is less concerned about stealth than APT29; prioritize speed.

### Phase Mapping
1. **Recon:** Enumerate email addresses (LinkedIn, theHarvester, hunter.io). Scan for CVEs on internet-facing services (Exchange, Outlook Web, VPN gateways).
2. **Initial Access:** Credential phishing portal (clone target webmail) or CVE exploitation (prioritize Outlook CVE-2023-23397 if Exchange present). Brute-force/spray webmail if phishing not approved.
3. **Execution:** PowerShell for initial C2 stager. Scheduled tasks for persistence. WMI for lateral commands.
4. **Persistence:** Registry Run keys + scheduled tasks. If stealth is required, service creation with legitimate-looking names.
5. **Privilege Escalation:** Kerberoast → local kernel exploit → DCSync. APT28 chains these rapidly.
6. **Lateral Movement:** Pass-the-Hash via SMB, RDP with harvested credentials. Stage tools on network shares.
7. **Collection & Exfil:** Automated file collection by extension (.doc, .pdf, .pst, .xlsx), RAR compress, exfil over HTTPS C2 or to cloud storage.

### Kill Chain Timing
- **Initial Access → First C2:** 1-4 hours
- **C2 → Lateral Movement:** 2-12 hours
- **Lateral → Domain Admin:** 1-3 days
- **Domain Admin → Objective Complete:** 1-7 days

### LOLBins Preference
APT28 uses: `rundll32.exe`, `mshta.exe`, `certutil.exe`, `bitsadmin.exe`, `wmic.exe`, `reg.exe`, `schtasks.exe`.

### EDR Evasion Notes
APT28 invests moderate effort in evasion: AMSI bypass, ETW patching, process injection via early bird APC. Less sophisticated than APT29 or Turla but sufficient against endpoint solutions that rely primarily on signature detection.
