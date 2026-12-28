# Honeypot & Decoy Detection

## Overview
Techniques and tools for identifying honeypots, decoys, canary tokens, and deception technology during authorized penetration testing.

## Supported Honeypot Types
- Kippo/Cowrie (SSH)
- Dionaea (Multi-protocol)
- Conpot (SCADA/ICS)
- Glastopf (Web)
- HoneyD (Network)
- Thinkst Canary
- OpenCanary

## Detection Methods

### Service Banner Analysis
Match banners against known honeypot defaults (e.g., specific OpenSSH versions used by Cowrie).

### Port Profile Analysis
Honeypots often expose too many services on a single host. A host with 20+ open ports on common services is suspicious.

### OS Fingerprint Consistency
Real hosts have consistent OS signatures. Honeypots may show conflicting fingerprints across different probes.

### Latency Analysis
Honeypots may show artificially uniform latency or deliberate delays (tarpits).

### TTL Consistency
Inconsistent TTL values across packets suggest a simulated network stack.

### Canary Token Detection
Scan files and responses for embedded tracking tokens from Thinkst, BurpCollaborator, Interactsh, DNSLog, CEYE.

## Usage
```python
from tools.evasion.honeypot_detector import HoneypotDetector
detector = HoneypotDetector()
result = detector.detect_honeypot("192.168.1.100")
canaries = detector.detect_canary_tokens(file_content)
```
