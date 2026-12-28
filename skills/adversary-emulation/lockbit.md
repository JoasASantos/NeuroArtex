---
name: lockbit
description: "LockBit (Water Selkie / Gold Mystic / Bitwise Spider) adversary emulation profile — Ransomware-as-a-Service, most prolific ransomware operation 2022-2024."
metadata:
  subdomain: adversary-emulation
  tags: [lockbit, ransomware, raas, extortion, water-selkie, gold-mystic, bitwise-spider]
  mitre_attack: [T1190, T1133, T1566.001, T1078, T1059.001, T1059.003, T1047, T1053.005, T1547.001, T1543.003, T1068, T1055, T1134, T1027, T1036, T1070, T1218, T1562.001, T1562.009, T1003, T1110, T1552, T1021.001, T1021.002, T1550.002, T1570, T1560, T1486, T1490, T1489, T1071.001, T1573, T1090, T1041, T1567]
---

# LockBit — Adversary Emulation Profile

LockBit is the most prolific Ransomware-as-a-Service (RaaS) operation from 2022–2024, responsible for approximately 25% of all ransomware attacks globally during that period. The operation offers ransomware tooling and infrastructure to affiliates who conduct the actual intrusions, with LockBit operators taking a percentage of ransoms paid. Disrupted by Operation Cronos (February 2024, international law enforcement operation led by NCA/FBI), but affiliates continue to operate with leaked/modified builders.

## Attribution & Motivation

- **Operator:** Criminal enterprise. Lead developer "LockBitSupp" identified as Dmitry Khoroshev (Russian national, indicted May 2024).
- **Model:** RaaS with 100+ active affiliates. Affiliates perform intrusions; LockBit provides encryptor, negotiation site, leak site.
- **Motivation:** **Financial** — ransom payment. Double/triple extortion (encrypt + leak + DDoS threat). Estimated $500M+ in ransom payments collected.
- **Confidence:** **High** — Operation Cronos seizure, DOJ indictments, extensive affiliate tracking.

## Targeting

- **Sectors:** Indiscriminate — healthcare, education, government, manufacturing, financial services, technology, legal, critical infrastructure. The only restriction was (nominally) post-Soviet states.
- **Regions:** Global. United States (primary), Europe, Asia-Pacific, Latin America.

## TTPs by ATT&CK Tactic (Affiliate Common Patterns)

### Initial Access
- **T1190** — Exploit public-facing applications: Citrix Bleed (CVE-2023-4966, most popular in 2023-2024), FortiGate, PaperCut, MOVEit, Exchange.
- **T1133** — VPN exploitation and exposed RDP.
- **T1566.001** — Spearphishing (less common than exploitation).
- **T1078** — Purchased credentials from initial access brokers (IABs).

### Execution
- **T1059.001 / .003** — PowerShell and cmd.
- **T1047** — WMI for remote deployment.
- **T1053.005** — Scheduled tasks for ransomware deployment.

### Persistence & Privilege Escalation
- **T1547.001** — Registry Run keys.
- **T1543.003** — Windows services.
- **T1068** — Local privilege escalation exploits.
- **T1055** — Process injection.

### Defense Evasion
- **T1562.001** — Disable AV/EDR (GMER, Process Hacker, TDSSKiller abuse, BYOVD).
- **T1562.009** — Safe Mode boot to bypass EDR.
- **T1027** — Obfuscated payloads.
- **T1070** — Clear event logs.

### Pre-Ransomware Actions
- **T1003** — Credential dumping for lateral movement.
- **T1021.001 / .002** — RDP and SMB for deployment.
- **T1550.002** — Pass the Hash.
- **T1560** — Archive data for exfiltration before encryption.

### Impact
- **T1486** — Data encrypted for impact (LockBit 3.0 / LockBit Black encryptor).
- **T1490** — Inhibit system recovery (delete shadow copies, disable Windows Recovery).
- **T1489** — Service stop (stop backup services, database services, AV services).

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **LockBit 3.0 (Black)** | Ransomware | Based on BlackMatter; anti-analysis, multi-threaded encryption |
| **LockBit Green** | Ransomware | Based on Conti leaked source; targets VMware ESXi |
| **StealBit** | Exfil | Custom data exfiltration tool |
| **Cobalt Strike** | C2 | Standard affiliate post-exploitation |
| **Mimikatz** | Credential | Standard credential dumping |
| **PsExec / WMIC** | Lateral | Deployment across network |
| **GMER / PCHunter** | Anti-AV | Used to kill AV/EDR processes |
| **Rclone** | Exfil | Cloud-based data exfiltration to MEGA, etc. |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `exploit` (IAB/CVE) → `c2` → credential harvest → lateral movement → data exfil → ransomware deploy
- **Tempo:** Fast. Affiliates aim for encryption within days of initial access.
- **Noise level:** Escalating — quiet during recon/lateral, then very loud at ransomware deployment.

### Phase Mapping
1. **Initial Access:** Exploit Citrix Bleed or other VPN/edge vulnerability. Alternative: buy access from IAB.
2. **Post-Exploitation:** Deploy Cobalt Strike Beacon. Dump credentials. Enumerate AD.
3. **Lateral Movement:** RDP with admin credentials to domain controller. PsExec to file servers.
4. **Data Exfil:** StealBit or Rclone to exfiltrate sensitive data before encryption (double extortion).
5. **Pre-Encryption:** Disable AV/EDR (Safe Mode trick or BYOVD). Kill backup services. Delete shadow copies.
6. **Ransomware Deployment:** Deploy LockBit 3.0 via GPO, PsExec, or scheduled task across all reachable systems. Configure ransom note with negotiation URL.

### Kill Chain Timing
- **Initial Access → Domain Admin:** 1-5 days
- **Domain Admin → Data Exfil Complete:** 1-3 days
- **Exfil → Encryption:** Hours (often overnight/weekend)
- **Total dwell:** 3-10 days typical (some affiliates faster)
