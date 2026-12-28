---
name: ics-plc-firmware
description: "PLC firmware security skill — firmware extraction, binary analysis, modification detection, integrity verification, vulnerability research on embedded PLC firmware."
metadata:
  subdomain: ics-ot
  tags: [plc, firmware, binary-analysis, reverse-engineering, ics, ot, embedded]
  mitre_ics_attack: [T0843, T0845, T0857, T0862, T0873, T0839]
---

# PLC Firmware Analysis

PLC firmware analysis is critical for detecting supply-chain compromise, verifying integrity, identifying vulnerabilities, and understanding device capabilities. This skill covers firmware extraction, analysis, and modification detection for major PLC vendors.

> **Safety Warning:** Firmware extraction via network protocols (upload) is generally safe. Firmware modification and re-flashing (download) can brick PLCs permanently. Physical hardware extraction (JTAG, SPI flash) requires appropriate equipment and authorization. ALWAYS confirm RoE.

## Firmware Extraction Methods

### Method 1: Network Protocol Upload (Safe)

```bash
# Siemens S7 — Upload PLC program and system data via snap7
python3 -I -c '
import snap7
client = snap7.client.Client()
client.connect("TARGET_IP", 0, 1)

# Read system state block (SDB) — contains firmware metadata
sdb = client.read_szl(0x0011, 0x0000)  # Module identification
print(f"SDB data: {sdb.hex()[:200]}")

# Upload OB1 (main program block)
ob1 = client.full_upload(snap7.types.Block_OB, 1)
with open("ob1_backup.bin", "wb") as f:
    f.write(ob1)
print(f"OB1 uploaded: {len(ob1)} bytes")

client.disconnect()
'

# Rockwell — Upload PLC program via pycomm3
python3 -I -c '
from pycomm3 import LogixDriver
with LogixDriver("TARGET_IP") as plc:
    tags = plc.get_tag_list()
    # Program structure gives insight into firmware capabilities
    for t in tags[:20]:
        print(f"{t.tag_name}: {t.type_name}")
'
```

### Method 2: Firmware File Analysis (Offline)

```bash
# If firmware update files are available (.s7p, .upd, .bin, etc.)

# binwalk — Identify embedded file systems and compression
binwalk -e firmware.bin
binwalk --entropy firmware.bin  # Check for encryption

# strings — Extract readable strings
strings -n 8 firmware.bin | grep -i "version\|password\|key\|admin\|debug\|serial\|copyright"

# File type identification
file firmware.bin
hexdump -C firmware.bin | head -50

# Check for known signatures
binwalk -R "\\x7fELF" firmware.bin  # ELF binaries
binwalk -R "PK" firmware.bin        # ZIP archives
binwalk -R "\\x1f\\x8b" firmware.bin # GZIP
```

### Method 3: Hardware Extraction (Physical Access Required)

```bash
# JTAG extraction (requires JTAG adapter + OpenOCD)
# openocd -f interface/jlink.cfg -f target/stm32f4x.cfg \
#   -c "init; halt; flash read_image firmware_dump.bin 0x08000000 0x100000; exit"

# SPI Flash extraction (requires SPI programmer)
# flashrom -p ch341a_spi -r firmware_spi.bin

# UART console access
# screen /dev/ttyUSB0 115200
# minicom -D /dev/ttyUSB0 -b 115200
```

## Firmware Analysis

```bash
# After extraction, analyze the firmware:

# 1. Identify architecture
file extracted_binary
readelf -h extracted_binary 2>/dev/null  # If ELF

# 2. Identify OS/RTOS
strings firmware.bin | grep -i "vxworks\|qnx\|linux\|freertos\|threadx\|nucleus\|ecos"

# 3. Find hardcoded credentials
strings firmware.bin | grep -iE "(password|passwd|pwd|secret|key|token|credential|auth)" | head -20

# 4. Find network services
strings firmware.bin | grep -iE "(telnet|ssh|ftp|http|snmp|tftp|web)" | head -20

# 5. Find crypto material
strings firmware.bin | grep -iE "(BEGIN.*KEY|BEGIN.*CERT|-----)" | head -10

# 6. Ghidra / radare2 analysis
# r2 -A firmware.bin
# ghidra: Import → select correct architecture (ARM, MIPS, x86, etc.)
```

## Modification Detection

```python
# Compare firmware versions to detect tampering
python3 -I -c '
import hashlib
import os

def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

# Compare current firmware against known-good baseline
current = hash_file("firmware_current.bin")
baseline = hash_file("firmware_baseline.bin")

if current == baseline:
    print("[+] Firmware integrity VERIFIED — matches baseline")
else:
    print("[!] FIRMWARE MISMATCH — possible modification detected!")
    print(f"    Current:  {current}")
    print(f"    Baseline: {baseline}")
    
    # Binary diff to find modified regions
    import difflib
    with open("firmware_current.bin", "rb") as f1, open("firmware_baseline.bin", "rb") as f2:
        d1, d2 = f1.read(), f2.read()
        changes = 0
        for i in range(min(len(d1), len(d2))):
            if d1[i] != d2[i]:
                changes += 1
                if changes <= 10:
                    print(f"    Diff at offset 0x{i:08X}: {d1[i]:02X} -> {d2[i]:02X}")
        print(f"    Total modified bytes: {changes}")
'
```

## Vendor-Specific Notes

### Siemens (S7-300/400/1200/1500)
- Firmware updates via `.upd` files or TIA Portal
- S7-1200/1500 support firmware integrity checks (but can be bypassed on older firmware)
- SDB (System Data Blocks) contain configuration that can be uploaded via S7comm

### Rockwell/Allen-Bradley (ControlLogix, CompactLogix)
- Firmware via `.dmk` files or ControlFLASH utility
- CIP protocol allows program upload but not firmware extraction
- Some controllers have JTAG test points on the PCB

### Schneider Electric (Modicon M340/M580)
- Firmware via Unity Pro / EcoStruxure Control Expert
- Modbus/UMAS protocol for program upload
- Known vulnerabilities in Modicon firmware update process

## MITRE ICS ATT&CK Mapping
- **T0843** — Program Download (firmware modification)
- **T0845** — Program Upload (firmware extraction)
- **T0857** — System Firmware (firmware analysis and tampering)
- **T0862** — Supply Chain Compromise (firmware supply chain)
- **T0873** — Project File Infection
- **T0839** — Module Firmware (peripheral module firmware)
