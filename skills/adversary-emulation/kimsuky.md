---
name: kimsuky
description: "Kimsuky (Emerald Sleet / Velvet Chollima / Thallium / Black Banshee / APT43 / SharpTongue) adversary emulation profile — North Korea, credential theft and espionage targeting think tanks, government, nuclear research."
metadata:
  subdomain: adversary-emulation
  tags: [kimsuky, emerald-sleet, velvet-chollima, thallium, apt43, north-korea, dprk, espionage, credential-theft, G0094]
  mitre_attack: [T1583, T1589, T1598.003, T1566.001, T1566.002, T1566.003, T1189, T1078, T1059.001, T1059.003, T1059.005, T1059.006, T1047, T1053.005, T1547.001, T1543.003, T1574.002, T1068, T1055, T1027, T1036, T1070, T1218, T1562, T1003, T1056.001, T1552, T1539, T1021, T1550, T1560, T1074, T1071.001, T1573, T1090, T1102, T1041, T1567]
---

# Kimsuky (Emerald Sleet, APT43) — Adversary Emulation Profile

Kimsuky (MITRE ATT&CK **G0094**; also Emerald Sleet, Velvet Chollima, Thallium, Black Banshee, APT43, SharpTongue, Springtail, TA406) is a North Korean state-sponsored cyber-espionage group attributed to the **RGB** (Reconnaissance General Bureau), specifically the **63rd Research Center**. Active since at least 2012, Kimsuky specializes in credential theft and social engineering targeting think tanks, government officials, academics, journalists, and nuclear/defense researchers to support North Korea's nuclear weapons and foreign policy intelligence requirements.

## Attribution & Motivation

- **Sponsor:** DPRK — RGB, 63rd Research Center.
- **Motivation:** **Espionage** — nuclear weapons intelligence, foreign policy intelligence, sanctions evasion intelligence. Also credential harvesting at scale for future operations.
- **Confidence:** **High** — NSA/FBI/CISA joint advisory (June 2023), ODNI attribution, extensive vendor reporting.

## Targeting

- **Sectors:** Government (foreign affairs, defense, national security), think tanks, academia (Korean studies, nuclear policy, East Asian affairs), media/journalists, defense industry, nuclear energy/research, NGOs.
- **Regions:** South Korea (primary), United States, Japan, Europe (think tanks and policy institutes).

## Notable Campaigns

- **2014 — Korea Hydro & Nuclear Power (KHNP).** Targeted South Korean nuclear plant operator; leaked stolen documents publicly.
- **2018–2024 — Perpetual credential harvesting.** Massive ongoing credential phishing campaigns impersonating Google, Yahoo, Microsoft, Naver (Korean), and Kakao login pages targeting diplomats, researchers, and journalists.
- **2023 — Reconnaissance and social engineering campaign.** CISA advisory detailed Kimsuky impersonating journalists, academics, and think tank researchers in multi-week email correspondence before delivering malware or credential harvesting links.
- **2023–2024 — DMARC exploitation.** Kimsuky exploited organizations with weak/missing DMARC policies to send spoofed emails from legitimate government and think tank domains.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1598.003** — Spearphishing for credential harvesting. Kimsuky's primary technique — often weeks of benign email correspondence building rapport before sending the credential harvesting link.
- **T1566.001 / .002 / .003** — Spearphishing with attachments (HWP files for Korean targets, macro docs), links, and via social media.
- **T1189** — Watering holes targeting Korean-language policy sites.

### Execution
- **T1059.001 / .003 / .005 / .006** — PowerShell, cmd, VBScript, Python.
- **T1047** — WMI.

### Persistence
- **T1547.001** — Registry Run keys.
- **T1574.002** — DLL side-loading.
- **T1053.005** — Scheduled tasks.

### Credential Access (Primary Objective)
- **T1056.001** — Keylogging (custom keyloggers in multiple languages).
- **T1552** — Credentials from files, browsers, email clients.
- **T1539** — Steal session cookies.
- Massive-scale credential harvesting phishing infrastructure targeting Google, Microsoft, Korean services.

### Collection & Exfiltration
- **T1560** — Archive collected data.
- **T1071.001** — HTTPS C2.
- **T1102** — Web services (Google Drive, OneDrive, Dropbox).
- **T1567** — Exfiltration to cloud storage.

## Toolset

| Tool | Type | Description |
|------|------|-------------|
| **BabyShark** | Backdoor | VBS-based backdoor with C2 via web services |
| **AppleSeed** | Backdoor | Full-featured backdoor for Windows (keylogging, screenshots, file theft) |
| **FlowerPower** | PowerShell RAT | PowerShell-based reconnaissance and collection |
| **GoldDragon** | Backdoor | Multi-stage backdoor with system profiling |
| **ReconShark** | Recon | Office macro-based reconnaissance tool |
| **RandomQuery** | Infostealer | Targeted information collection |
| **Credential harvesting infrastructure** | Phishing | Massive fleet of spoofed login pages (Google, Naver, Kakao, MS) |
| **Chrome remote desktop abuse** | Lateral | Using Chrome Remote Desktop for persistent access |

## Emulation Guidance

### Worker Configuration
- **Primary workers:** social engineering → credential harvest → account access → collection → `exfil`
- **Tempo:** Very patient. Weeks of rapport-building before payload delivery.
- **Noise level:** Low. Primarily email-based social engineering — minimal network indicators.

### Phase Mapping
1. **Target Research:** Identify think tank researchers, journalists, academics studying Korean/nuclear policy. Research their publications, conferences, and colleagues.
2. **Social Engineering:** Send benign initial email impersonating a colleague or journalist. Engage in multi-week correspondence building trust.
3. **Credential Harvest:** After trust established, send document link requiring Google/Microsoft login. Harvest credentials via phishing page.
4. **Account Access:** Access victim email, cloud storage, shared drives. Search for policy documents, meeting notes, diplomatic communications.
5. **Malware Deployment (if needed):** If deeper access required, send trojanized HWP/document via established email thread. Deploy AppleSeed/BabyShark.
6. **Collection:** Email archives, policy documents, meeting notes, contact lists. Contact lists used to identify next targets.

### Kill Chain Timing
- **Reconnaissance → First Email:** 1-7 days
- **Email Rapport Building:** 1-4 weeks
- **Credential Harvest:** 1-3 days after rapport
- **Account Access → Collection:** Days to weeks
- **Full campaign:** 1-3 months

### Social Engineering Templates
Kimsuky impersonates:
- Journalists requesting interviews about Korean policy
- Fellow academics inviting to conferences/webinars
- Think tank researchers sharing draft papers for review
- Government officials requesting policy input
