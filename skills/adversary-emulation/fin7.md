---
name: fin7
description: "FIN7 (Carbanak / Carbon Spider / Sangria Tempest / ELBRUS / ITG14) adversary emulation profile — financially motivated cybercrime group targeting POS, retail, hospitality, and evolving into ransomware."
metadata:
  subdomain: adversary-emulation
  tags: [fin7, carbanak, carbon-spider, sangria-tempest, financial, pos, retail, ransomware, G0046]
  mitre_attack: [T1583, T1588.002, T1566.001, T1566.002, T1189, T1078, T1059.001, T1059.003, T1059.005, T1059.007, T1047, T1053.005, T1547.001, T1543.003, T1574.002, T1546.011, T1055, T1134, T1027, T1027.002, T1036, T1070, T1218, T1553.002, T1562, T1003, T1056.001, T1552, T1021.001, T1021.002, T1550.002, T1570, T1560, T1074, T1071.001, T1573, T1090, T1041, T1657]
---

# FIN7 (Carbanak, Carbon Spider) — Adversary Emulation Profile

FIN7 (MITRE ATT&CK **G0046**; also Carbanak, Carbon Spider, Sangria Tempest, ELBRUS, ITG14, Navigator Group) is one of the most prolific financially motivated cybercrime groups, active since at least 2013. Originally focused on POS (point-of-sale) malware and payment card theft targeting retail and hospitality, FIN7 has evolved into ransomware operations (DarkSide, BlackMatter, ALPHV/BlackCat affiliate) and pentesting-as-a-service facade companies (Combi Security, Bastion Secure).

## Attribution & Motivation

- **Sponsor:** Criminal enterprise, primarily Eastern European (Ukrainian and Russian nationals). Three members arrested and convicted (2018–2021).
- **Motivation:** **Financial** — payment card theft, ransomware deployment, data extortion. Estimated $1B+ in losses to victims.
- **Confidence:** **High** — DOJ arrests and convictions, extensive vendor reporting.

## Targeting

- **Sectors:** Retail, hospitality, restaurants, food/beverage (POS systems), financial services, IT services. Post-2020: broader targeting for ransomware.
- **Regions:** United States (primary), Europe, Australia — anywhere with high-value POS environments.

## Notable Campaigns

- **2014–2017 — Carbanak banking raids.** Targeting banks directly — compromising SWIFT terminals and ATM management systems. Estimated $1B+ stolen from 100+ banks.
- **2017–2019 — Restaurant/retail POS campaign.** Targeted Chipotle, Arby's, Chili's, Saks Fifth Avenue, Lord & Taylor, and hundreds of other retail/hospitality chains. Phishing → POS malware → payment card exfiltration.
- **2018 — Combi Security facade.** FIN7 created a fake cybersecurity company "Combi Security" to recruit unwitting penetration testers to conduct intrusions.
- **2020–2021 — Bastion Secure facade.** Another fake pentest company used to recruit and conduct operations.
- **2021–2023 — Ransomware pivot.** FIN7 operators became affiliates for DarkSide (Colonial Pipeline adjacent), BlackMatter, and ALPHV/BlackCat ransomware.
- **2023–2024 — POWERTRASH/DICELOADER campaigns.** Phishing with malicious ads (malvertising) and fake software downloads targeting IT professionals.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1566.001 / .002** — Spearphishing with malicious attachments (macro-enabled docs, LNK files in ZIP) and links. Highly targeted, well-researched lures mimicking business communications.
- **T1189** — Drive-by compromise via malvertising (fake software download sites).
- **T1078** — Valid accounts from credential theft.

### Execution
- **T1059.001 / .003 / .005 / .007** — PowerShell (primary), cmd, VBScript, JavaScript/JScript.
- **T1047** — WMI for execution and lateral movement.

### Persistence
- **T1547.001** — Registry Run keys.
- **T1543.003** — Windows services.
- **T1574.002** — DLL side-loading.
- **T1546.011** — Application shimming.
- **T1053.005** — Scheduled tasks.

### Defense Evasion
- **T1027 / .002** — Obfuscation and packing. FIN7 invests heavily in AV bypass.
- **T1036** — Masquerading.
- **T1218** — Signed binary proxy execution (mshta, rundll32, regsvr32).
- **T1553.002** — Code signing with purchased or stolen certificates.
- **T1562** — Disable AV and security monitoring.

### Credential Access
- **T1003** — Credential dumping (Mimikatz, custom tools).
- **T1056.001** — Keylogging for POS admin credentials.
- **T1552** — Credentials from files, browsers, and password managers.

### Collection (POS-Specific)
- **POS RAM scraping** — Custom memory-scanning malware that extracts payment card data (Track 1/2) from POS terminal memory before encryption.
- **Screen capture** of POS admin interfaces.
- **T1074** — Data staging before exfiltration.

### C2
- **T1071.001** — HTTPS C2.
- **T1573** — Encrypted channels.
- **T1090** — DNS tunneling and proxy chains.

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **Carbanak** | RAT/Backdoor | Full-featured backdoor for banking operations; video recording, keylogging |
| **GRIFFON** | Backdoor | JavaScript-based lightweight backdoor |
| **BIRDDOG / JSSLoader** | Loader | .NET-based loader for initial access |
| **POWERTRASH** | Loader | PowerShell-based in-memory loader, heavily obfuscated |
| **DICELOADER / Lizar** | Backdoor | Modular post-exploitation framework |
| **Pillowmint** | POS malware | RAM scraper for payment card data extraction |
| **Boatlaunch** | Utility | Patches PowerShell to bypass AMSI |
| **BIOLOAD / BIRDWATCH** | Loader | DLL side-loading loaders |
| **Cobalt Strike** | C2 | Heavily customized Beacon deployments |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** `recon` → `exploit` (phishing) → `c2` → lateral → POS/financial target → `exfil`
- **Tempo:** Methodical. Weeks of reconnaissance, crafted phishing, then systematic lateral movement to payment systems.
- **Noise level:** Low-medium. Invest in AV bypass; avoid detection to maintain persistent access to POS network.

### Phase Mapping
1. **Recon:** Identify POS technology, payment processors, network architecture. Research employees for phishing (LinkedIn, company website).
2. **Initial Access:** Craft business-themed phishing lure (invoice, complaint, order). Malicious document → PowerShell → Cobalt Strike.
3. **Persistence:** Registry + scheduled task + DLL side-loading. Multiple redundant persistence methods.
4. **Lateral Movement:** Target POS admin workstations, payment servers, domain controllers. Use legitimate admin tools.
5. **POS Targeting:** Deploy RAM scraper on POS terminals. Configure exfiltration of Track 1/2 data to staging server.
6. **Data Exfil:** Encrypted exfiltration to attacker infrastructure. For ransomware: deploy RaaS payload after data theft.

### Kill Chain Timing
- **Phishing → Initial Shell:** 1-3 days (depends on target interaction)
- **Shell → Lateral Movement:** 3-7 days
- **Lateral → POS Access:** 1-3 weeks
- **POS Scraping Duration:** Weeks to months (continuous collection)
