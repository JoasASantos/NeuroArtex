from .base import EndpointAdapter, C2Error, check_single_line


class BruteRatelAdapter(EndpointAdapter):
    """Brute Ratel C4 (BRc4) adapter.

    BRc4 uses a REST API on the teamserver for managing badgers (agents),
    listeners, and payloads. Auth is via API key in the Authorization header.

    Config keys:
        base_url      – e.g. https://brc4-server:8443
        token / token_env – BRc4 API key or env var
        verify_tls    – default true
        timeout_seconds – default 60
        mode          – "http" (default) or "cli"
        cli_bin       – path to brc4-client binary (cli mode)
        command_map   – per-action CLI argv overrides (cli mode)
    """

    default_endpoints = {
        "status": "/api/server/status",
        "sessions": "/api/badgers",
        "listeners": "/api/listeners",
        "execute": "/api/badgers/{session}/task",
        "upload": "/api/badgers/{session}/upload",
        "download": "/api/badgers/{session}/download",
        "generate": "/api/payloads/generate",
        "kill": "/api/badgers/{session}/exit",
        "pivot": "/api/badgers/{session}/pivot",
        "profiles": "/api/profiles",
    }

    def pivot(self, session, target_host, target_port, protocol="smb"):
        """Create a pivot through a badger session."""
        for k, v in (("session", session), ("target_host", target_host), ("protocol", protocol)):
            check_single_line(k, v)
        if not session or not target_host:
            raise C2Error("session and target_host are required")
        try:
            target_port = int(target_port)
        except Exception:
            raise C2Error("target_port must be an integer")
        return self._http_or_cli(
            "pivot", "POST",
            values={"session": session},
            payload={"target_host": target_host, "target_port": target_port, "protocol": protocol},
            cli_values={"session": session, "target_host": target_host, "target_port": target_port, "protocol": protocol},
        )

    def profiles(self):
        """List malleable C2 profiles."""
        return self._http_or_cli("profiles", "GET")

    def generate(self, protocol="https", host="", port=443, os_name="windows", arch="x64", save="", fmt=""):
        for k, v in (("protocol", protocol), ("host", host), ("os", os_name), ("arch", arch)):
            check_single_line(k, v)
        if not host:
            raise C2Error("host is required")
        try:
            port = int(port)
        except Exception:
            raise C2Error("port must be an integer")
        payload = {
            "protocol": protocol,
            "host": host,
            "port": port,
            "os": os_name,
            "arch": arch,
            "format": fmt or "exe",
        }
        if save:
            payload["save"] = save
        return self._http_or_cli(
            "generate", "POST",
            payload=payload,
            cli_values={"protocol": protocol, "host": host, "port": port, "os": os_name, "arch": arch, "save": save, "format": fmt},
        )
