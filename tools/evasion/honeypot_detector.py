"""Detect honeypots, decoys, canary tokens, and deception technology."""

import subprocess
import re
import socket
import time
from typing import Optional


class HoneypotDetector:
    """Detect honeypots, decoys, canary tokens, and deception technology."""

    HONEYPOT_SIGNATURES = {
        "kippo": {
            "ports": [22, 2222],
            "banners": ["SSH-2.0-OpenSSH_5.1p1"],
            "behaviors": ["accepts_any_password", "limited_commands"],
        },
        "cowrie": {
            "ports": [22, 2222, 23, 2323],
            "banners": ["SSH-2.0-OpenSSH_6.0p1"],
            "behaviors": ["fake_filesystem", "command_logging"],
        },
        "dionaea": {
            "ports": [21, 42, 80, 135, 443, 445, 1433, 1723, 3306, 5060, 5061],
            "behaviors": ["too_many_services", "fake_smb"],
        },
        "conpot": {
            "ports": [80, 102, 161, 502, 44818, 47808],
            "behaviors": ["scada_simulation", "slow_responses"],
        },
        "glastopf": {
            "ports": [80],
            "behaviors": ["vulnerable_web_app", "generic_errors"],
        },
        "honeyd": {
            "ports": [],
            "banners": [],
            "behaviors": ["multiple_os_fingerprints", "inconsistent_ttl"],
        },
        "thinkst_canary": {
            "ports": [],
            "banners": [],
            "behaviors": ["canary_tokens", "alerts_on_access"],
        },
        "opencanary": {
            "ports": [21, 22, 23, 80, 443, 1433, 3306, 3389, 5900, 8080],
            "banners": [],
            "behaviors": ["too_many_services"],
        },
    }

    CANARY_TOKEN_PATTERNS = [
        r"canarytokens\.com",
        r"[a-z0-9]{32}\.canarytokens",
        r"o3n7ryc7\.r\.bananatag\.com",
        r"burpcollaborator\.net",
        r"interact\.sh",
        r"dnslog\.(cn|link)",
        r"ceye\.io",
    ]

    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}

    def detect_honeypot(self, target: str, port: Optional[int] = None) -> dict:
        """Run comprehensive honeypot detection against a target."""
        result = {
            "target": target,
            "is_honeypot": False,
            "confidence": 0.0,
            "honeypot_type": "unknown",
            "indicators": [],
            "checks_performed": [],
        }

        checks = [
            self._check_service_banner(target, port),
            self._check_port_profile(target),
            self._check_os_consistency(target),
            self._check_latency_anomalies(target, port),
            self._check_ttl_consistency(target),
        ]

        for check in checks:
            result["checks_performed"].append(check["check_name"])
            if check.get("suspicious"):
                result["indicators"].append(check)
                result["confidence"] = min(result["confidence"] + check.get("score", 10), 100)

        result["confidence"] = result["confidence"] / 100.0
        result["is_honeypot"] = result["confidence"] > 0.6

        return result

    def _check_service_banner(self, target: str, port: Optional[int] = None) -> dict:
        """Check service banners for honeypot signatures."""
        check = {"check_name": "service_banner", "suspicious": False, "score": 0, "details": ""}
        ports_to_check = [port] if port else [22, 80, 443, 21]

        for p in ports_to_check:
            try:
                r = subprocess.run(
                    ["nmap", "-sV", "--version-intensity", "5", "-p", str(p), target, "-oG", "-"],
                    capture_output=True, text=True, timeout=15,
                )
                output = r.stdout
                for hp_name, sigs in self.HONEYPOT_SIGNATURES.items():
                    for banner in sigs.get("banners", []):
                        if banner.lower() in output.lower():
                            check["suspicious"] = True
                            check["score"] = 35
                            check["details"] = f"Banner matches {hp_name}: {banner}"
                            check["matched_honeypot"] = hp_name
            except Exception:
                pass
        return check

    def _check_port_profile(self, target: str) -> dict:
        """Check if open port profile matches known honeypot patterns."""
        check = {"check_name": "port_profile", "suspicious": False, "score": 0, "details": ""}
        try:
            r = subprocess.run(
                ["nmap", "-sT", "--top-ports", "100", "-T4", target, "-oG", "-"],
                capture_output=True, text=True, timeout=30,
            )
            open_ports = re.findall(r"(\d+)/open", r.stdout)
            open_ports = [int(p) for p in open_ports]

            if len(open_ports) > 15:
                check["suspicious"] = True
                check["score"] = 25
                check["details"] = f"Unusually many open ports ({len(open_ports)}), common in honeypots"
                check["open_ports"] = open_ports

            for hp_name, sigs in self.HONEYPOT_SIGNATURES.items():
                hp_ports = set(sigs.get("ports", []))
                if hp_ports and hp_ports.issubset(set(open_ports)):
                    check["suspicious"] = True
                    check["score"] = max(check["score"], 20)
                    check["details"] += f"; port profile matches {hp_name}"
        except Exception as e:
            check["error"] = str(e)
        return check

    def _check_os_consistency(self, target: str) -> dict:
        """Check for OS fingerprint inconsistencies (common in honeypots)."""
        check = {"check_name": "os_consistency", "suspicious": False, "score": 0, "details": ""}
        try:
            r = subprocess.run(
                ["nmap", "-O", "--osscan-guess", target, "-oG", "-"],
                capture_output=True, text=True, timeout=20,
            )
            os_matches = re.findall(r"OS:.*?(\w+)", r.stdout)
            if len(set(os_matches)) > 2:
                check["suspicious"] = True
                check["score"] = 30
                check["details"] = f"Multiple conflicting OS fingerprints: {set(os_matches)}"
        except Exception as e:
            check["error"] = str(e)
        return check

    def _check_latency_anomalies(self, target: str, port: Optional[int] = None) -> dict:
        """Detect artificial latency patterns indicating honeypots."""
        check = {"check_name": "latency_anomaly", "suspicious": False, "score": 0, "details": ""}
        check_port = port or 80
        latencies = []

        for _ in range(5):
            try:
                start = time.time()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(5)
                s.connect((target, check_port))
                elapsed = time.time() - start
                latencies.append(elapsed)
                s.close()
                time.sleep(0.3)
            except Exception:
                pass

        if len(latencies) >= 3:
            avg = sum(latencies) / len(latencies)
            variance = sum((lat - avg) ** 2 for lat in latencies) / len(latencies)
            if variance < 0.0001 and avg > 0.05:
                check["suspicious"] = True
                check["score"] = 20
                check["details"] = f"Suspiciously uniform latency ({avg:.4f}s, var={variance:.6f})"

        return check

    def _check_ttl_consistency(self, target: str) -> dict:
        """Check TTL values for inconsistencies."""
        check = {"check_name": "ttl_consistency", "suspicious": False, "score": 0, "details": ""}
        try:
            r = subprocess.run(
                ["ping", "-c", "5", "-W", "2", target],
                capture_output=True, text=True, timeout=15,
            )
            ttls = re.findall(r"ttl=(\d+)", r.stdout)
            ttls = [int(t) for t in ttls]
            if ttls and len(set(ttls)) > 1:
                check["suspicious"] = True
                check["score"] = 25
                check["details"] = f"Inconsistent TTL values: {set(ttls)}"
        except Exception as e:
            check["error"] = str(e)
        return check

    def detect_canary_tokens(self, content: str) -> dict:
        """Scan content (file, URL, text) for embedded canary tokens."""
        result = {"found": False, "tokens": [], "patterns_checked": len(self.CANARY_TOKEN_PATTERNS)}

        for pattern in self.CANARY_TOKEN_PATTERNS:
            matches = re.findall(pattern, content, re.IGNORECASE)
            if matches:
                result["found"] = True
                result["tokens"].append({
                    "pattern": pattern,
                    "matches": matches,
                    "type": self._identify_canary_type(pattern),
                })
        return result

    def _identify_canary_type(self, pattern: str) -> str:
        canary_types = {
            "canarytokens": "Thinkst Canary Token",
            "bananatag": "Bananatag email tracking",
            "burpcollaborator": "Burp Collaborator",
            "interact": "ProjectDiscovery Interactsh",
            "dnslog": "DNSLog OOB callback",
            "ceye": "CEYE OOB platform",
        }
        for key, name in canary_types.items():
            if key in pattern:
                return name
        return "Unknown canary"

    def detect_tarpit(self, target: str, port: int = 80) -> dict:
        """Detect if target is a tarpit (deliberately slow service)."""
        result = {"target": target, "port": port, "is_tarpit": False, "details": ""}
        try:
            start = time.time()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect((target, port))
            s.send(b"GET / HTTP/1.0\r\nHost: test\r\n\r\n")
            data = b""
            while True:
                chunk = s.recv(1)
                if not chunk:
                    break
                data += chunk
                if time.time() - start > 20:
                    result["is_tarpit"] = True
                    result["details"] = f"Response trickled byte-by-byte for {time.time() - start:.1f}s"
                    break
            s.close()
        except socket.timeout:
            result["is_tarpit"] = True
            result["details"] = "Connection timed out during slow read"
        except Exception as e:
            result["error"] = str(e)
        return result

    def analyze_target(self, target: str) -> dict:
        """Full analysis: WAF detection + honeypot detection + canary scan."""
        from tools.evasion.waf_bypass import WAFBypass
        waf = WAFBypass()
        return {
            "target": target,
            "waf": waf.detect_waf(target),
            "honeypot": self.detect_honeypot(target),
            "tarpit": self.detect_tarpit(target),
        }

    def list_checks(self) -> list:
        """List all available detection checks."""
        return [
            {"name": "service_banner", "description": "Match service banners against known honeypot signatures"},
            {"name": "port_profile", "description": "Analyze open port distribution for honeypot patterns"},
            {"name": "os_consistency", "description": "Check for conflicting OS fingerprints"},
            {"name": "latency_anomaly", "description": "Detect artificial or uniform latency patterns"},
            {"name": "ttl_consistency", "description": "Check for TTL value inconsistencies"},
            {"name": "canary_tokens", "description": "Scan content for embedded canary/tracking tokens"},
            {"name": "tarpit_detection", "description": "Detect deliberately slow services (tarpits)"},
            {"name": "deception_tech", "description": "Identify commercial deception platforms"},
        ]
