---
name: scattered-spider
description: "Scattered Spider (Octo Tempest / UNC3944 / Star Fraud / Muddled Libra / 0ktapus) adversary emulation profile — social engineering, SIM swap, cloud-native intrusion."
metadata:
  subdomain: adversary-emulation
  tags: [scattered-spider, octo-tempest, unc3944, social-engineering, sim-swap, cloud, identity, ransomware]
  mitre_attack: [T1566.004, T1598.004, T1078, T1078.004, T1199, T1059.001, T1059.003, T1059.009, T1098, T1098.001, T1098.003, T1098.005, T1136.003, T1556.006, T1068, T1484.002, T1027, T1036, T1070, T1562, T1621, T1528, T1539, T1111, T1056, T1550, T1021.007, T1114.002, T1530, T1213, T1071.001, T1102, T1567, T1657]
---

# Scattered Spider (Octo Tempest) — Adversary Emulation Profile

Scattered Spider (also Octo Tempest, UNC3944, Star Fraud, Muddled Libra, 0ktapus) is a loosely affiliated English-speaking cybercrime collective active since 2022. Distinguished by aggressive social engineering (vishing, SIM swapping, MFA fatigue), cloud-native operations, and targeting of identity providers (Okta, Azure AD/Entra ID). Responsible for high-profile breaches of MGM Resorts, Caesars Entertainment, Twilio, Mailchimp, and dozens of technology companies.

## Attribution & Motivation

- **Sponsor:** Criminal collective, primarily English-speaking members (US, UK). Some members arrested (2023-2024). Affiliated with "The Com" / "Star Fraud" community.
- **Motivation:** **Financial** — cryptocurrency theft, ransomware (ALPHV/BlackCat affiliate), extortion, SIM swap fraud.
- **Confidence:** **High** — FBI, Microsoft Threat Intelligence, Mandiant, CrowdStrike reporting. Multiple arrests.

## Targeting

- **Sectors:** Technology, telecom, BPO (business process outsourcing), gaming/hospitality, financial services, retail, healthcare.
- **Regions:** United States (primary), United Kingdom, global technology companies.

## Notable Campaigns

- **2022 — 0ktapus campaign.** Phished Okta credentials from 130+ organizations via SMS phishing mimicking Okta login. Compromised Twilio, Mailchimp, Cloudflare (attempted), Signal (via Twilio).
- **2023 — MGM Resorts.** Vishing call to IT help desk → Okta admin access → deployed ALPHV/BlackCat ransomware. $100M+ estimated losses. Casino operations disrupted for days.
- **2023 — Caesars Entertainment.** Similar social engineering → $15M ransom paid.
- **2023–2024 — Technology sector campaign.** Targeted dozens of tech companies via identity provider compromise, SMS phishing, and SIM swapping.

## TTPs by ATT&CK Tactic

### Initial Access
- **T1566.004** — Spearphishing via voice (vishing). Call IT help desk impersonating employees to reset MFA/passwords. Extremely effective.
- **T1598.004** — Phishing for information via SMS. Mass SMS campaigns with fake Okta/Azure AD login pages.
- **T1078.004** — Cloud account access via stolen credentials.
- **T1199** — Trusted relationship abuse (compromise of identity providers gives access to downstream victims).
- **SIM Swapping** — Port victim phone numbers to attacker SIM for SMS-based MFA bypass.

### Persistence (Cloud-Native)
- **T1098.001 / .003 / .005** — Add credentials to service principals, modify OAuth app permissions, register attacker devices.
- **T1136.003** — Create cloud accounts.
- **T1556.006** — Modify multi-factor authentication settings (downgrade to SMS, add attacker device).
- **T1098** — Add attacker phone as MFA device.

### Privilege Escalation
- **T1484.002** — Domain trust modification in cloud (federation abuse).
- **T1068** — Exploit identity provider misconfigurations.

### Credential Access
- **T1621** — MFA request generation (MFA fatigue/bombing — repeated push notifications until victim approves).
- **T1528** — Steal OAuth/application access tokens.
- **T1539** — Steal session cookies.
- **T1111** — MFA interception via real-time phishing proxies (EvilProxy, EvilGinx).
- **T1056** — Keylogging via browser extensions or cloud-synced clipboard.

### Collection & Exfiltration
- **T1114.002** — Email collection from cloud mailboxes.
- **T1530** — Data from cloud storage (SharePoint, OneDrive, S3, GCS).
- **T1213** — Data from information repositories (Confluence, Jira, Slack, internal wikis).
- **T1567** — Exfiltration to cloud storage.
- **T1657** — Financial theft (cryptocurrency wallet draining, wire fraud).

### C2
- **T1071.001** — HTTPS.
- **T1102** — Web services (Telegram for coordination, cloud services for C2).
- Uses legitimate remote access tools: AnyDesk, TeamViewer, Splashtop, Tailscale, ngrok.

## Emulation Guidance

### Worker Configuration
- **Primary workers:** social engineering → identity provider compromise → cloud recon → data theft/ransomware
- **Tempo:** Fast. Scattered Spider moves within hours of initial access.
- **Noise level:** High for initial access (vishing, mass SMS), then moderate for post-exploitation.

### Phase Mapping
1. **Recon:** Identify IT help desk phone numbers, Okta/Azure AD tenant, MFA type. Research employees on LinkedIn for impersonation.
2. **Initial Access:** Vishing to IT help desk ("Hi, I'm [employee], I got a new phone and can't access Okta. Can you reset my MFA?"). Alternative: SMS phishing to employees with fake Okta login link.
3. **MFA Bypass:** SIM swap for SMS-based MFA. MFA fatigue for push-based MFA. EvilProxy for FIDO2/hardware key (less common).
4. **Privilege Escalation:** From regular user → Okta admin (by social engineering help desk again, or finding admin credentials in cloud storage). Create new admin accounts. Modify federation settings.
5. **Lateral Movement:** Use Okta SSO to access all downstream applications. Access code repositories, CI/CD, cloud consoles. Deploy remote access tools (AnyDesk) on key servers.
6. **Data Exfil & Ransomware:** Exfiltrate sensitive data from SharePoint/Confluence. Deploy ALPHV/BlackCat ransomware for double extortion.

### Kill Chain Timing
- **Vishing → Okta Access:** Minutes to hours
- **Okta → Admin Escalation:** Hours to 1 day
- **Admin → Full Environment:** 1-3 days
- **Data Exfil → Ransomware Deployment:** 1-5 days

### Social Engineering Scripts
FIN7 uses business lures; Scattered Spider uses **employee impersonation**:
- "Hi, this is [name] from [department]. I'm traveling and my phone broke. Can you help me reset my Okta MFA?"
- "I'm locked out of my account after the security update. Can you send me a password reset?"
- "I'm new to the team and IT told me to call this number to get my SSO set up."

### Key Differentiators
- Cloud-native: operates almost entirely in SaaS/IaaS — minimal endpoint footprint.
- Social engineering is primary initial access, not CVE exploitation.
- Uses legitimate remote access tools instead of custom malware.
- Young operators with native English fluency make vishing highly effective.
