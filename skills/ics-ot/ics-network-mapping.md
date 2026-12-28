---
name: ics-network-mapping
description: "ICS/OT passive and active network discovery skill — protocol identification, asset inventory, network segmentation assessment, Purdue model mapping."
metadata:
  subdomain: ics-ot
  tags: [ics, ot, network-mapping, asset-inventory, purdue-model, scada, passive-recon]
  mitre_ics_attack: [T0802, T0840, T0842, T0846, T0861, T0888]
---

# ICS/OT Network Mapping

Mapping an ICS/OT network requires a fundamentally different approach than IT network scanning. Active scanning can crash PLCs, disrupt processes, and create safety hazards. Passive techniques are strongly preferred. This skill covers safe ICS network discovery, protocol identification, and asset inventory.

> **Safety Warning:** Active scanning (nmap, Nessus, etc.) can crash ICS devices. Many PLCs have fragile TCP/IP stacks that cannot handle unexpected traffic. ALWAYS start with passive techniques. Active scanning ONLY with explicit RoE approval and during maintenance windows.

## Purdue Model Reference

| Level | Name | Devices | Priority |
|-------|------|---------|----------|
| 5 | Enterprise | Corporate IT, email, ERP | Standard IT |
| 4 | Business Planning | Historian, MES, SCADA servers | High |
| 3.5 | DMZ | Data diodes, jump hosts, firewalls | Critical |
| 3 | Site Operations | HMI, engineering workstations, historian | Very High |
| 2 | Area Control | SCADA, DCS controllers | Critical |
| 1 | Basic Control | PLCs, RTUs, IEDs | Critical — NO active scanning |
| 0 | Process | Sensors, actuators, field devices | Critical — NO scanning |

## Phase 1: Passive Discovery (Safe)

```bash
# Passive network capture — identify ICS protocols by signature
tshark -i eth0 -f "not broadcast and not multicast" -T fields \
  -e ip.src -e ip.dst -e tcp.dstport -e udp.dstport \
  -e frame.protocols -Y "
    modbus || s7comm || dnp3 || enip || bacnet || 
    opcua || profinet || iec60870_104 || goose || mms
  " -c 1000

# Identify ICS protocols by port
tshark -i eth0 -T fields -e ip.src -e ip.dst -e tcp.dstport \
  -Y "tcp.dstport==502 or tcp.dstport==102 or tcp.dstport==20000 or \
      tcp.dstport==44818 or tcp.dstport==4840 or tcp.dstport==2404 or \
      udp.dstport==47808 or udp.dstport==2222" -c 500

# Passive asset identification via MAC OUI
tshark -i eth0 -T fields -e eth.src -e eth.src_resolved \
  -Y "eth.src_resolved contains \"Siemens\" or \
      eth.src_resolved contains \"Rockwell\" or \
      eth.src_resolved contains \"Schneider\" or \
      eth.src_resolved contains \"ABB\" or \
      eth.src_resolved contains \"Honeywell\" or \
      eth.src_resolved contains \"Emerson\" or \
      eth.src_resolved contains \"GE\"" -c 100 | sort -u
```

## Phase 2: Protocol-Specific Discovery (Low Risk)

```bash
# Modbus device discovery (read-only)
nmap -p 502 --open --script=modbus-discover 10.0.0.0/24

# S7comm device identification (read-only)
nmap -p 102 --open --script=s7-info 10.0.0.0/24

# BACnet discovery (broadcast, low risk)
nmap -p 47808 -sU --open --script=bacnet-info 10.0.0.0/24

# EtherNet/IP identity (read-only)
nmap -p 44818 --open --script=enip-info 10.0.0.0/24

# OPC-UA endpoint discovery (read-only)
nmap -p 4840 --open -sV 10.0.0.0/24

# DNP3 identification
nmap -p 20000 --open -sV 10.0.0.0/24
```

## Phase 3: Network Segmentation Assessment

```bash
# Test IT-to-OT boundary
# From IT network, can you reach ICS ports?
nmap -p 502,102,20000,44818,4840,47808,2404 --open \
  -Pn --max-retries 1 --max-rtt-timeout 2s OT_SUBNET/24

# Check for dual-homed hosts (connected to both IT and OT)
# Look for hosts with multiple interfaces
arp -a | sort

# Check routing between zones
traceroute -n OT_DEVICE_IP

# Firewall rule assessment
# Document what traffic is allowed between Purdue levels
```

## Asset Inventory Template

For each discovered device, record:

| Field | Source | Example |
|-------|--------|---------|
| IP Address | Passive capture | 10.1.2.100 |
| MAC Address | ARP/passive | 00:0E:CF:12:34:56 |
| Vendor (OUI) | MAC lookup | Siemens AG |
| Protocol | Traffic analysis | S7comm |
| Port | Traffic analysis | 102/tcp |
| Device Type | Protocol response | S7-315-2DP |
| Firmware Version | Protocol response | V3.3.17 |
| Purdue Level | Network location | Level 1 (Basic Control) |
| Criticality | Process role | High |

## ICS Protocol Quick Reference

| Protocol | Port | Transport | Auth | Encryption | Vendor |
|----------|------|-----------|------|------------|--------|
| Modbus TCP | 502/tcp | TCP | None | None | Open standard |
| S7comm | 102/tcp | ISO-TSAP | Password (weak) | None | Siemens |
| DNP3 | 20000/tcp | TCP/UDP | SA v5 (optional) | Optional | Power/Water |
| EtherNet/IP CIP | 44818/tcp | TCP | None | None | Rockwell/AB |
| OPC-UA | 4840/tcp | TCP | X.509/user | TLS (optional) | Multi-vendor |
| BACnet/IP | 47808/udp | UDP | None | None | Building automation |
| PROFINET | Layer 2 | Ethernet | None | None | Siemens |
| IEC 60870-5-104 | 2404/tcp | TCP | None | None | Power grid |
| IEC 61850 MMS | 102/tcp | ISO-TSAP | None | None | Power substations |
| GOOSE | Layer 2 | Ethernet | None | None | Power substations |

## MITRE ICS ATT&CK Mapping
- **T0802** — Automated Collection
- **T0840** — Network Connection Enumeration
- **T0842** — Network Sniffing
- **T0846** — Remote System Discovery
- **T0861** — Point & Tag Identification
- **T0888** — Remote System Information Discovery
