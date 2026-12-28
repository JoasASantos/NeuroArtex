---
name: rhysida
description: "Rhysida ransomware group adversary emulation profile — targets healthcare, education, government, and critical infrastructure with double extortion."
metadata:
  subdomain: adversary-emulation
  tags: [rhysida, ransomware, healthcare, education, government, double-extortion]
  mitre_attack: [T1190, T1133, T1566.001, T1078, T1059.001, T1059.003, T1047, T1053.005, T1547.001, T1543.003, T1068, T1055, T1027, T1036, T1070, T1562.001, T1003, T1110, T1552, T1021.001, T1021.002, T1550.002, T1570, T1560, T1486, T1490, T1489, T1071.001, T1573, T1041, T1567]
---

# Rhysida — Adversary Emulation Profile

Rhysida is a ransomware group active since May 2023, notable for aggressively targeting sectors typically considered off-limits by some ransomware groups: **healthcare**, **education**, and **government**. The group operates a double-extortion model (encrypt + data leak) and has been responsible for high-profile attacks including Prospect Medical Holdings (affecting 16+ U.S. hospitals), the British Library, the Chilean Army, the City of Columbus (Ohio), and Insomniac Games (Sony subsidiary). CISA/FBI issued a joint advisory (AA23-319A) in November 2023.

## Attribution & Motivation

- **Operator:** Criminal group, likely Russian-speaking based on operational patterns and ransomware-forum presence. Possible Vice Society rebranding/overlap.
- **Model:** Ransomware-as-a-Service (RaaS) with affiliates.
- **Motivation:** **Financial** — ransom payment and data auction. Notably auctions stolen data to the highest bidder if ransom isn't paid.

## Targeting

- **Sectors:** Healthcare (primary differentiator — no ethical boundaries), education (K-12 and universities), government (municipal and federal), manufacturing, IT, defense industrial base.
- **Regions:** United States, Europe, Latin America, Australia.

## Notable Campaigns

- **2023 — Prospect Medical Holdings.** Attacked healthcare system operating 16+ hospitals across four U.S. states. Emergency rooms diverted, surgeries postponed.
- **2023 — British Library.** Stole 600GB of data, encrypted systems. Library operations disrupted for months. Estimated £7M+ recovery cost.
- **2023 — Chilean Army.** Stolen military documents leaked on dark web.
- **2024 — City of Columbus, Ohio.** 6.5TB of data stolen including PII of 500,000+ residents.
- **2024 — Insomniac Games (Sony).** 1.67TB of game development data leaked including unreleased Wolverine game assets.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1190** — Exploit public-facing applications (Citrix Bleed CVE-2023-4966, Zerologon CVE-2020-1472, ConnectWise ScreenConnect CVE-2024-1709).
- **T1133** — VPN exploitation and exposed RDP.
- **T1566.001** — Phishing with malicious attachments.
- **T1078** — Valid accounts (purchased credentials, brute-forced VPN/RDP).

### Execution
- **T1059.001 / .003** — PowerShell and cmd.
- **T1047** — WMI.
- **T1053.005** — Scheduled tasks.

### Persistence & Privilege Escalation
- **T1547.001** — Registry Run keys.
- **T1543.003** — Windows services.
- **T1068** — Zerologon and other local privilege escalation.
- **T1055** — Process injection.

### Defense Evasion
- **T1562.001** — Terminate AV/EDR processes. Known to use PowerShell scripts specifically crafted to kill security processes.
- **T1027** — Obfuscated ransomware binary.
- **T1070** — Clear event logs.

### Pre-Ransomware
- **T1003** — Credential dumping (ntds.dit via ntdsutil).
- **T1110** — Password spraying.
- **T1021.001 / .002** — RDP and SMB for lateral movement.
- **T1550.002** — Pass the Hash.
- **T1560** — Archive data for exfiltration before encryption.

### Impact
- **T1486** — Data encryption (4096-bit RSA + ChaCha20). Appends `.rhysida` extension. Drops PDF ransom note.
- **T1490** — Delete shadow copies (vssadmin, wmic).
- **T1489** — Stop backup and database services.

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `exploit` (VPN/Citrix CVE) → `c2` → credential harvest → lateral → data exfil → ransomware deploy
- **Tempo:** Moderate. 3-7 days typical dwell before encryption.
- **Noise level:** Escalating — quiet during recon, loud at encryption.

### Phase Mapping
1. **Initial Access:** Exploit Citrix Bleed, ConnectWise ScreenConnect, or brute-force RDP/VPN. Alternative: purchased credentials.
2. **Post-Exploitation:** Deploy Cobalt Strike Beacon or SystemBC. Enumerate AD with ADRecon, BloodHound.
3. **Credential Harvesting:** ntdsutil for NTDS.dit. Secretsdump for LSASS/SAM.
4. **Lateral Movement:** RDP with admin credentials. PsExec to domain controller, file servers, backup servers.
5. **Data Exfil:** Exfiltrate sensitive data via MEGA, cloud storage, or direct upload. Prioritize PII, financial records, medical records for maximum extortion leverage.
6. **Pre-Encryption:** Kill AV/EDR processes via PowerShell. Disable Windows Defender. Delete shadow copies.
7. **Encrypt:** Deploy Rhysida encryptor via GPO or PsExec. Leave PDF ransom note directing to Tor portal.

### Kill Chain Timing
- **Initial Access → Domain Admin:** 1-3 days
- **Domain Admin → Data Exfil:** 1-3 days
- **Exfil → Encryption:** Hours to 1 day
- **Total dwell:** 3-7 days
