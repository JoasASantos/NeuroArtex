from .base import EndpointAdapter


class HavocAdapter(EndpointAdapter):
    """Havoc C2 framework adapter.

    Havoc exposes a REST API (Teamserver) for managing demons (agents),
    listeners, and payloads. The default Teamserver API listens on port 40056.

    Config keys:
        base_url      – e.g. https://teamserver:40056
        token / token_env – Bearer token or env var name
        verify_tls    – default true
        timeout_seconds – default 60
        mode          – "http" (default) or "cli"
        cli_bin       – path to havoc-client binary (cli mode)
        command_map   – per-action CLI argv overrides (cli mode)
    """

    default_endpoints = {
        "status": "/api/v1/server/status",
        "sessions": "/api/v1/demons",
        "listeners": "/api/v1/listeners",
        "execute": "/api/v1/demons/{session}/command",
        "upload": "/api/v1/demons/{session}/upload",
        "download": "/api/v1/demons/{session}/download",
        "generate": "/api/v1/payloads/generate",
        "kill": "/api/v1/demons/{session}/exit",
        "pivot": "/api/v1/demons/{session}/pivot",
        "inject": "/api/v1/demons/{session}/inject",
        "sleep": "/api/v1/demons/{session}/sleep",
    }

    def pivot(self, session, target_host, target_port, protocol="smb"):
        """Create a pivot through an existing demon session."""
        from .base import check_single_line, C2Error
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

    def inject(self, session, pid, shellcode_path=""):
        """Inject shellcode into a remote process."""
        from .base import check_single_line, C2Error
        check_single_line("session", session)
        if not session or not pid:
            raise C2Error("session and pid are required")
        try:
            pid = int(pid)
        except Exception:
            raise C2Error("pid must be an integer")
        return self._http_or_cli(
            "inject", "POST",
            values={"session": session},
            payload={"pid": pid, "shellcode_path": shellcode_path},
            cli_values={"session": session, "pid": pid, "shellcode_path": shellcode_path},
        )

    def sleep(self, session, interval, jitter=0):
        """Adjust callback sleep interval and jitter."""
        from .base import check_single_line, C2Error
        check_single_line("session", session)
        if not session:
            raise C2Error("session is required")
        try:
            interval = int(interval)
            jitter = int(jitter)
        except Exception:
            raise C2Error("interval and jitter must be integers")
        return self._http_or_cli(
            "sleep", "POST",
            values={"session": session},
            payload={"interval": interval, "jitter": jitter},
            cli_values={"session": session, "interval": interval, "jitter": jitter},
        )
