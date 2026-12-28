---
name: ics-scada-hmi
description: "SCADA/HMI web interface testing skill — default credential testing, screen manipulation, unauthenticated access, historian data access, operator impersonation."
metadata:
  subdomain: ics-ot
  tags: [scada, hmi, human-machine-interface, web, default-credentials, ics, ot]
  mitre_ics_attack: [T0801, T0802, T0823, T0836, T0831, T0855, T0859, T0861]
---

# SCADA/HMI Web Interface Testing

Modern SCADA systems and HMIs (Human-Machine Interfaces) increasingly use web-based interfaces for operator access. These web applications are often running on internal networks with minimal security: default credentials, no HTTPS, missing authentication, known CVEs in embedded web servers.

> **Safety Warning:** HMI screens often have direct control capabilities (start/stop pumps, open/close valves, adjust setpoints). Clicking controls on a live HMI affects the physical process. ALWAYS use read-only observation first.

## Common HMI Web Platforms

| Vendor | Product | Default Port | Default Credentials |
|--------|---------|-------------|-------------------|
| Siemens | WinCC / TIA Portal WebServer | 80, 443 | admin/admin, admin/100 |
| Schneider | ClearSCADA / EcoStruxure | 80, 443, 5481 | admin/admin, ClearSCADA/ClearSCADA |
| GE | iFIX / CIMPLICITY WebSpace | 80, 443 | Administrator/(blank) |
| Rockwell | FactoryTalk View SE | 80, 443, 5002 | admin/admin |
| Inductive Automation | Ignition | 8088, 8043 | admin/password |
| AVEVA (Wonderware) | InTouch Web Viewer | 80, 443 | wwadmin/wwadmin |
| Honeywell | Experion PKS Web | 80, 443 | (varies) |
| ABB | 800xA Web Server | 80, 443 | admin/admin |
| VTScada | Web Client | 80, 443 | admin/admin |

## Discovery

```bash
# Find web-based HMIs on common ports
nmap -p 80,443,8080,8443,8088,8043,5481,5002 --open -sV OT_SUBNET/24

# Look for HMI-specific headers
curl -s -I http://TARGET_IP/ | grep -i "server\|x-powered-by\|www-authenticate"

# Common HMI URL paths
for path in / /scada /hmi /webaccess /ignition /web /runtime /viewer /dashboard; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "http://TARGET_IP$path")
  echo "$path -> $code"
done
```

## Default Credential Testing

```bash
# Test common SCADA/HMI default credentials
# ALWAYS check vendor documentation first

# Ignition (most common open-source SCADA)
curl -s -X POST "http://TARGET_IP:8088/data/login" \
  --form-string "username=admin" --form-string "password=password"

# Generic form-based login testing
hydra -l admin -P /usr/share/seclists/Passwords/Default-Credentials/scada-pass.txt \
  TARGET_IP http-post-form "/login:user=^USER^&pass=^PASS^:Invalid" -t 1 -w 3
```

## Unauthenticated Access Check

```bash
# Check if HMI screens are accessible without login
# Many HMIs serve process graphics over HTTP without authentication

# Check for Ignition unauthenticated WebDev endpoints
curl -s "http://TARGET_IP:8088/system/webdev/"
curl -s "http://TARGET_IP:8088/main/system/webdev/apiEndpoints"

# Check for exposed OPC-UA endpoints via web
curl -s "http://TARGET_IP:8088/system/opcua/browse"

# Check for exposed historian data
curl -s "http://TARGET_IP/api/historian/data"
curl -s "http://TARGET_IP/api/tags"
```

## Screen Observation (Read-Only)

```python
# Capture HMI screen content for documentation
# Use browser automation to screenshot process screens

# Using playwright/selenium (if available)
python3 -I -c '
# Document what process information is visible
# - Process values (temperatures, pressures, flow rates)
# - Equipment status (running/stopped, open/closed)
# - Alarm status and history
# - Trend data and historical values
# - Network topology diagrams
# - User accounts and permissions (if visible)
print("Manual observation: document all visible process data")
print("Screenshot each HMI screen for the report")
'
```

## Known CVEs (Check Specific Versions)

```bash
# Common SCADA/HMI CVEs to check:
# Ignition: CVE-2023-39476 (auth bypass), CVE-2023-39477, CVE-2023-39478
# Siemens WinCC: CVE-2023-48363, CVE-2023-48364
# Schneider ClearSCADA: CVE-2023-5984, CVE-2023-5985
# GE iFIX: CVE-2023-0598 (auth bypass)
# AVEVA: CVE-2023-33873, CVE-2023-34982

# Check if version is vulnerable
# searchsploit <product name>
# or query NVD API for specific product
```

## MITRE ICS ATT&CK Mapping
- **T0801** — Monitor Process State (HMI screen reading)
- **T0802** — Automated Collection (historian data access)
- **T0823** — Graphical User Interface (HMI screen manipulation)
- **T0836** — Modify Parameter (setpoint changes via HMI)
- **T0831** — Manipulation of Control (operator actions via HMI)
- **T0855** — Unauthorized Command Message
- **T0859** — Valid Accounts (default credentials)
- **T0861** — Point & Tag Identification
