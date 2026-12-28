---
name: alphv-blackcat
description: "ALPHV/BlackCat (Sphynx) adversary emulation profile — Rust-based ransomware, triple extortion, cross-platform, affiliate-driven."
metadata:
  subdomain: adversary-emulation
  tags: [alphv, blackcat, sphynx, ransomware, raas, rust, triple-extortion]
  mitre_attack: [T1190, T1133, T1566.001, T1078, T1059.001, T1059.003, T1047, T1053.005, T1547.001, T1543.003, T1068, T1055, T1027, T1036, T1070, T1562.001, T1003, T1110, T1552, T1021, T1550.002, T1570, T1560, T1486, T1490, T1489, T1071.001, T1573, T1041, T1567]
---

# ALPHV / BlackCat — Adversary Emulation Profile

ALPHV/BlackCat (also Sphynx) is a sophisticated Ransomware-as-a-Service operation notable for being the first major ransomware written in Rust, enabling cross-platform encryption (Windows, Linux, VMware ESXi). Active from November 2021 until its disruption/exit scam in March 2024. Operated by former members of DarkSide/BlackMatter. Known for triple extortion (encrypt + data leak + DDoS/harassment) and high-profile attacks including Change Healthcare ($22M ransom), MGM Resorts, and Reddit.

## Attribution & Motivation

- **Operator:** Criminal enterprise with roots in DarkSide (Colonial Pipeline) and BlackMatter. Russian-speaking operators.
- **Model:** RaaS with vetted affiliates (including Scattered Spider). 80/20 split (affiliate/operator) for ransoms under $1.5M; 90/10 above.
- **Motivation:** **Financial** — ransom, data extortion. Pioneered searchable leak site and SEC complaint filing as extortion leverage.

## Targeting

- **Sectors:** Healthcare (Change Healthcare — largest U.S. healthcare disruption), hospitality/gaming, financial services, technology, education, government, legal.
- **Regions:** Global. Healthcare targeting drew exceptional attention from U.S. government.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1190** — Exploit public-facing applications.
- **T1133** — Compromised VPN (Citrix, Fortinet, Cisco).
- **T1078** — Valid accounts (purchased credentials, social engineering — Scattered Spider affiliate overlap).
- **T1566.001** — Phishing.

### Execution & Persistence
- **T1059.001 / .003** — PowerShell and cmd.
- **T1047** — WMI.
- **T1547.001** — Registry Run keys.
- **T1543.003** — Windows services.

### Defense Evasion
- **T1562.001** — Disable AV/EDR. Known for Terminator/Spyboy BYOVD technique (vulnerable Zemana driver) and "Poortry/Stonestop" signed kernel drivers to kill EDR processes.
- **T1027** — Rust-compiled binary naturally resistant to static analysis. Custom packing.
- **T1070** — Clear event logs.

### Impact
- **T1486** — Data encryption. Rust encryptor supports AES-128, ChaCha20. Configurable via JSON config embedded in binary (supports targeting specific extensions, directories, network shares).
- **T1490** — Shadow copy deletion, disable recovery.
- **T1489** — Service and process termination (backup, database, AV).
- **Linux/ESXi variant:** Encrypts VMware virtual machines, targeting `vmdk`, `vmem`, `vmsn` files.

## Emulation Guidance

### Worker Configuration
- **Primary workers:** Similar to LockBit but with emphasis on cross-platform (Linux/ESXi targeting).
- **Tempo:** Moderate. 5-14 days typical dwell.
- **Noise level:** Escalating — quiet → loud at encryption.

### Phase Mapping
1. **Initial Access:** VPN exploitation or purchased access. If Scattered Spider affiliate: vishing + identity provider compromise.
2. **Post-Exploitation:** Cobalt Strike/Brute Ratel C4. Credential harvesting.
3. **EDR Kill:** Deploy BYOVD (Terminator technique) to kill endpoint protection before encryption.
4. **Data Exfil:** ExMatter custom exfil tool or Rclone. Target healthcare records, PII, financial data for maximum extortion leverage.
5. **Cross-Platform:** Identify VMware ESXi hosts. Deploy Linux variant to encrypt VMs directly.
6. **Encryption:** Deploy ALPHV encryptor with customized JSON config. Ransom note directs to Tor negotiation site.
7. **Extortion Escalation:** If victim doesn't pay: publish data on searchable leak site, file SEC complaint (as done with MeridianLink), harass employees/customers.

### Kill Chain Timing
- **Initial Access → Domain Admin:** 2-7 days
- **Domain Admin → Data Exfil:** 2-5 days
- **Exfil → Encryption:** 1-3 days
- **Total dwell:** 5-14 days typical
