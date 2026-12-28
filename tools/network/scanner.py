"""
NeuroArtex Network Scanner - Nmap, Masscan, and infrastructure testing integration.
Provides comprehensive network reconnaissance, service enumeration, and vulnerability scanning.
"""

import subprocess
import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Optional
from dataclasses import dataclass, field


@dataclass
class Host:
    ip: str
    hostname: str = ""
    state: str = "unknown"
    os_guess: str = ""
    ports: list = field(default_factory=list)
    scripts: dict = field(default_factory=dict)


@dataclass
class Port:
    number: int
    protocol: str = "tcp"
    state: str = "unknown"
    service: str = ""
    version: str = ""
    banner: str = ""
    scripts: dict = field(default_factory=dict)


@dataclass
class ScanResult:
    scanner: str
    target: str
    start_time: str = ""
    end_time: str = ""
    hosts: list = field(default_factory=list)
    raw_output: str = ""
    xml_output: str = ""


class NetworkScanner:
    def __init__(
        self,
        nmap_path: str = "nmap",
        masscan_path: str = "masscan",
        nuclei_path: str = "nuclei",
        timeout: int = 300,
    ):
        self.nmap_path = nmap_path
        self.masscan_path = masscan_path
        self.nuclei_path = nuclei_path
        self.timeout = timeout

    def _run(self, cmd: list[str], timeout: Optional[int] = None) -> dict:
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
            )
            return {
                "success": result.returncode == 0,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode,
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "stdout": "", "stderr": "Scan timed out", "returncode": -1}
        except FileNotFoundError as e:
            return {"success": False, "stdout": "", "stderr": str(e), "returncode": -1}

    # --- Nmap ---

    def nmap_scan(
        self,
        target: str,
        ports: str = "",
        scan_type: str = "default",
        scripts: Optional[list[str]] = None,
        extra_args: Optional[list[str]] = None,
        output_xml: Optional[str] = None,
    ) -> ScanResult:
        cmd = [self.nmap_path]

        type_flags = {
            "default": ["-sV"],
            "quick": ["-T4", "-F"],
            "stealth": ["-sS", "-T2"],
            "full": ["-sV", "-sC", "-O", "-A"],
            "udp": ["-sU", "-sV"],
            "aggressive": ["-A", "-T4"],
            "vuln": ["-sV", "--script=vuln"],
            "ping": ["-sn"],
            "os_detect": ["-O"],
            "service": ["-sV", "--version-intensity", "5"],
        }
        cmd.extend(type_flags.get(scan_type, ["-sV"]))

        if ports:
            cmd.extend(["-p", ports])

        if scripts:
            cmd.extend(["--script", ",".join(scripts)])

        xml_path = output_xml or f"/tmp/nmap_scan_{os.getpid()}.xml"
        cmd.extend(["-oX", xml_path])

        if extra_args:
            cmd.extend(extra_args)

        cmd.append(target)

        result = self._run(cmd, timeout=self.timeout)
        scan = ScanResult(scanner="nmap", target=target, raw_output=result["stdout"])

        if os.path.exists(xml_path):
            with open(xml_path) as f:
                scan.xml_output = f.read()
            scan.hosts = self._parse_nmap_xml(xml_path)
            if not output_xml:
                os.unlink(xml_path)

        return scan

    def _parse_nmap_xml(self, xml_path: str) -> list[Host]:
        hosts = []
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except ET.ParseError:
            return hosts

        for host_elem in root.findall(".//host"):
            addr_elem = host_elem.find("address[@addrtype='ipv4']")
            if addr_elem is None:
                addr_elem = host_elem.find("address[@addrtype='ipv6']")
            if addr_elem is None:
                continue

            host = Host(ip=addr_elem.get("addr", ""))

            status = host_elem.find("status")
            if status is not None:
                host.state = status.get("state", "unknown")

            hostname_elem = host_elem.find(".//hostname")
            if hostname_elem is not None:
                host.hostname = hostname_elem.get("name", "")

            os_match = host_elem.find(".//osmatch")
            if os_match is not None:
                host.os_guess = os_match.get("name", "")

            for port_elem in host_elem.findall(".//port"):
                port = Port(
                    number=int(port_elem.get("portid", 0)),
                    protocol=port_elem.get("protocol", "tcp"),
                )
                state_elem = port_elem.find("state")
                if state_elem is not None:
                    port.state = state_elem.get("state", "unknown")

                svc = port_elem.find("service")
                if svc is not None:
                    port.service = svc.get("name", "")
                    port.version = f"{svc.get('product', '')} {svc.get('version', '')}".strip()
                    port.banner = svc.get("extrainfo", "")

                for script_elem in port_elem.findall("script"):
                    port.scripts[script_elem.get("id", "")] = script_elem.get("output", "")

                host.ports.append(port)

            for script_elem in host_elem.findall(".//hostscript/script"):
                host.scripts[script_elem.get("id", "")] = script_elem.get("output", "")

            hosts.append(host)
        return hosts

    def nmap_vuln_scan(self, target: str, ports: str = "") -> ScanResult:
        return self.nmap_scan(target, ports=ports, scan_type="vuln")

    def nmap_script_scan(self, target: str, scripts: list[str], ports: str = "") -> ScanResult:
        return self.nmap_scan(target, ports=ports, scripts=scripts)

    # --- Masscan ---

    def masscan_scan(
        self,
        target: str,
        ports: str = "1-65535",
        rate: int = 10000,
        output_json: Optional[str] = None,
    ) -> ScanResult:
        json_path = output_json or f"/tmp/masscan_{os.getpid()}.json"
        cmd = [
            self.masscan_path, target,
            "-p", ports,
            "--rate", str(rate),
            "-oJ", json_path,
        ]

        result = self._run(cmd, timeout=self.timeout)
        scan = ScanResult(scanner="masscan", target=target, raw_output=result["stdout"])

        if os.path.exists(json_path):
            try:
                with open(json_path) as f:
                    content = f.read().strip()
                    if content.endswith(","):
                        content = content[:-1]
                    if not content.startswith("["):
                        content = "[" + content + "]"
                    data = json.loads(content)
                    scan.hosts = self._parse_masscan_json(data)
            except (json.JSONDecodeError, ValueError):
                pass
            if not output_json:
                os.unlink(json_path)

        return scan

    def _parse_masscan_json(self, data: list[dict]) -> list[Host]:
        host_map: dict[str, Host] = {}
        for entry in data:
            ip = entry.get("ip", "")
            if not ip:
                continue
            if ip not in host_map:
                host_map[ip] = Host(ip=ip, state="up")

            for p in entry.get("ports", []):
                port = Port(
                    number=p.get("port", 0),
                    protocol=p.get("proto", "tcp"),
                    state=p.get("status", "open"),
                    service=p.get("service", {}).get("name", ""),
                    banner=p.get("service", {}).get("banner", ""),
                )
                host_map[ip].ports.append(port)

        return list(host_map.values())

    # --- Nuclei ---

    def nuclei_scan(
        self,
        target: str,
        templates: Optional[list[str]] = None,
        severity: Optional[list[str]] = None,
        tags: Optional[list[str]] = None,
        output_json: Optional[str] = None,
    ) -> list[dict]:
        json_path = output_json or f"/tmp/nuclei_{os.getpid()}.json"
        cmd = [self.nuclei_path, "-u", target, "-jsonl", "-o", json_path]

        if templates:
            for t in templates:
                cmd.extend(["-t", t])
        if severity:
            cmd.extend(["-severity", ",".join(severity)])
        if tags:
            cmd.extend(["-tags", ",".join(tags)])

        self._run(cmd, timeout=self.timeout)

        findings = []
        if os.path.exists(json_path):
            with open(json_path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            findings.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
            if not output_json:
                os.unlink(json_path)
        return findings

    # --- Combined workflows ---

    def discovery_scan(self, target: str) -> dict:
        ping = self.nmap_scan(target, scan_type="ping")
        live_hosts = [h.ip for h in ping.hosts if h.state == "up"]

        results = {"live_hosts": live_hosts, "port_scans": [], "services": []}

        for host_ip in live_hosts[:50]:
            quick = self.nmap_scan(host_ip, scan_type="quick")
            results["port_scans"].append({
                "host": host_ip,
                "open_ports": [
                    {"port": p.number, "service": p.service, "version": p.version}
                    for h in quick.hosts for p in h.ports if p.state == "open"
                ],
            })
        return results

    def full_port_scan(self, target: str) -> ScanResult:
        return self.nmap_scan(target, ports="1-65535", scan_type="service")

    def web_scan(self, target: str) -> dict:
        nmap_result = self.nmap_scan(
            target,
            ports="80,443,8080,8443,8000,3000,5000,9090",
            scripts=["http-title", "http-headers", "http-methods", "http-robots.txt", "ssl-cert"],
        )
        nuclei_result = self.nuclei_scan(target, tags=["cve", "exposure", "misconfig"], severity=["critical", "high", "medium"])

        return {
            "nmap": {
                "hosts": [
                    {
                        "ip": h.ip,
                        "ports": [
                            {"port": p.number, "service": p.service, "version": p.version, "scripts": p.scripts}
                            for p in h.ports
                        ],
                    }
                    for h in nmap_result.hosts
                ],
            },
            "nuclei": nuclei_result,
        }

    def api_scan(self, target: str, wordlist: Optional[str] = None) -> dict:
        nmap_result = self.nmap_scan(
            target,
            ports="80,443,8080,8443,3000,5000,8000,9090",
            scripts=["http-methods", "http-headers"],
        )
        nuclei_result = self.nuclei_scan(target, tags=["api", "exposure", "token"], severity=["critical", "high", "medium"])

        return {
            "service_detection": {
                "hosts": [
                    {"ip": h.ip, "ports": [{"port": p.number, "service": p.service, "version": p.version} for p in h.ports]}
                    for h in nmap_result.hosts
                ],
            },
            "vulnerabilities": nuclei_result,
        }

    def infrastructure_audit(self, target: str) -> dict:
        discovery = self.discovery_scan(target)
        results = {"discovery": discovery, "vuln_scans": [], "ssl_checks": []}

        for ps in discovery["port_scans"]:
            host_ip = ps["host"]
            open_ports = [str(p["port"]) for p in ps["open_ports"]]
            if not open_ports:
                continue

            vuln = self.nmap_scan(host_ip, ports=",".join(open_ports), scan_type="vuln")
            results["vuln_scans"].append({
                "host": host_ip,
                "findings": [
                    {"port": p.number, "scripts": p.scripts}
                    for h in vuln.hosts for p in h.ports if p.scripts
                ],
            })

            ssl_ports = [p["port"] for p in ps["open_ports"] if p["service"] in ("https", "ssl", "tls")]
            if ssl_ports:
                ssl = self.nmap_scan(
                    host_ip,
                    ports=",".join(str(p) for p in ssl_ports),
                    scripts=["ssl-cert", "ssl-enum-ciphers"],
                )
                results["ssl_checks"].append({
                    "host": host_ip,
                    "certs": [
                        {"port": p.number, "scripts": p.scripts}
                        for h in ssl.hosts for p in h.ports if p.scripts
                    ],
                })

        return results

    def smb_scan(self, target: str) -> ScanResult:
        return self.nmap_scan(
            target,
            ports="445,139",
            scripts=["smb-enum-shares", "smb-enum-users", "smb-os-discovery", "smb-vuln-ms17-010", "smb-protocols"],
        )

    def dns_enum(self, domain: str) -> ScanResult:
        return self.nmap_scan(
            domain,
            ports="53",
            scripts=["dns-brute", "dns-zone-transfer", "dns-srv-enum", "dns-nsec-enum"],
        )

    def snmp_scan(self, target: str) -> ScanResult:
        return self.nmap_scan(
            target,
            ports="161",
            scan_type="udp",
            scripts=["snmp-info", "snmp-brute", "snmp-interfaces", "snmp-processes"],
        )
