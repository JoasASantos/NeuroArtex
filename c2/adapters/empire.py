from .base import EndpointAdapter, C2Error, check_single_line


class EmpireAdapter(EndpointAdapter):
    """PowerShell Empire / Starkiller adapter.

    Empire 5.x exposes a REST API on the teamserver (default port 1337) for
    managing agents, listeners, stagers, and modules. Auth uses a Bearer token
    obtained via /api/admin/login.

    Config keys:
        base_url      – e.g. https://empire-server:1337
        token / token_env – Empire API token or env var
        username      – login username (token-less auth)
        password / password_env – login password (token-less auth)
        verify_tls    – default true
        timeout_seconds – default 60
        mode          – "http" (default) or "cli"
    """

    default_endpoints = {
        "status": "/api/v2/meta/version",
        "sessions": "/api/v2/agents",
        "listeners": "/api/v2/listeners",
        "execute": "/api/v2/agents/{session}/tasks/shell",
        "upload": "/api/v2/agents/{session}/tasks/upload",
        "download": "/api/v2/agents/{session}/tasks/download",
        "generate": "/api/v2/stagers",
        "kill": "/api/v2/agents/{session}",
        "modules": "/api/v2/modules",
        "credentials": "/api/v2/credentials",
    }

    def __init__(self, name, cfg):
        super().__init__(name, cfg)
        self._auto_token = None

    def token(self):
        tok = super().token()
        if tok:
            return tok
        if self._auto_token:
            return self._auto_token
        import json
        import os
        import urllib.request
        import urllib.error
        username = self.cfg.get("username", "")
        pw_env = self.cfg.get("password_env")
        password = os.environ.get(pw_env, "") if pw_env else self.cfg.get("password", "")
        if not username or not password:
            return ""
        base = self.cfg.get("base_url", "").rstrip("/")
        if not base:
            return ""
        payload = json.dumps({"username": username, "password": password}).encode()
        req = urllib.request.Request(
            base + "/api/admin/login",
            data=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        ctx = None
        if str(self.cfg.get("verify_tls", True)).lower() in ("0", "false", "no"):
            import ssl
            ctx = ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                body = json.loads(resp.read().decode("utf-8", "replace"))
                self._auto_token = body.get("token", "")
                return self._auto_token
        except Exception:
            return ""

    def execute(self, session, command):
        check_single_line("session", session)
        check_single_line("command", command)
        if not session or not command:
            raise C2Error("session and command are required")
        return self._http_or_cli(
            "execute", "POST",
            values={"session": session},
            payload={"command": command},
            cli_values={"session": session, "command": command},
        )

    def generate(self, protocol="https", host="", port=443, os_name="windows", arch="x64", save="", fmt=""):
        for k, v in (("protocol", protocol), ("host", host), ("os", os_name)):
            check_single_line(k, v)
        if not host:
            raise C2Error("host is required")
        try:
            port = int(port)
        except Exception:
            raise C2Error("port must be an integer")
        stager_type = fmt or "multi_launcher"
        payload = {
            "StagerName": stager_type,
            "Listener": protocol,
            "options": {
                "Host": "%s:%d" % (host, port),
                "OutFile": save,
            },
        }
        return self._http_or_cli(
            "generate", "POST",
            payload=payload,
            cli_values={"protocol": protocol, "host": host, "port": port, "os": os_name, "arch": arch, "save": save, "format": fmt},
        )

    def kill(self, session):
        check_single_line("session", session)
        if not session:
            raise C2Error("session is required")
        return self._http_or_cli(
            "kill", "DELETE",
            values={"session": session},
            cli_values={"session": session},
        )

    def modules(self):
        """List available Empire modules."""
        return self._http_or_cli("modules", "GET")

    def credentials(self):
        """List harvested credentials."""
        return self._http_or_cli("credentials", "GET")
