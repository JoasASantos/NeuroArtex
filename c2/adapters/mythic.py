from .base import EndpointAdapter, C2Error, check_single_line


class MythicAdapter(EndpointAdapter):
    """Mythic C2 framework adapter.

    Mythic uses a GraphQL API (Hasura) with JWT auth. This adapter wraps the
    REST-compatible endpoints exposed by the Mythic server for agent, callback,
    task, and payload management.

    Config keys:
        base_url      – e.g. https://mythic-server:7443
        token / token_env – Mythic API token or env var
        verify_tls    – default true
        timeout_seconds – default 60
        mode          – "http" (default) or "cli"
        cli_bin       – path to mythic-cli binary (cli mode)
        command_map   – per-action CLI argv overrides (cli mode)
        graphql       – if true, use GraphQL mutations instead of REST (advanced)
    """

    default_endpoints = {
        "status": "/api/v1.4/health",
        "sessions": "/api/v1.4/callbacks/",
        "listeners": "/api/v1.4/c2profiles/",
        "execute": "/api/v1.4/tasks/",
        "upload": "/api/v1.4/files/upload/",
        "download": "/api/v1.4/files/download/",
        "generate": "/api/v1.4/payloads/create_payload",
        "kill": "/api/v1.4/callbacks/{session}/toggle_active",
        "payloads": "/api/v1.4/payloads/",
        "operators": "/api/v1.4/operators/",
        "operations": "/api/v1.4/operations/",
    }

    def execute(self, session, command):
        check_single_line("session", session)
        check_single_line("command", command)
        if not session or not command:
            raise C2Error("session and command are required")
        parts = command.split(None, 1)
        payload = {
            "callback_id": int(session),
            "command": parts[0],
            "params": parts[1] if len(parts) > 1 else "",
        }
        return self._http_or_cli(
            "execute", "POST",
            payload=payload,
            cli_values={"session": session, "command": command},
        )

    def generate(self, protocol="https", host="", port=443, os_name="linux", arch="amd64", save="", fmt=""):
        for k, v in (("protocol", protocol), ("host", host), ("os", os_name), ("arch", arch)):
            check_single_line(k, v)
        if not host:
            raise C2Error("host is required")
        try:
            port = int(port)
        except Exception:
            raise C2Error("port must be an integer")
        payload = {
            "payload_type": fmt or "apollo",
            "c2_profiles": [{
                "c2_profile": protocol,
                "c2_profile_parameters": {
                    "callback_host": host,
                    "callback_port": port,
                },
            }],
            "build_parameters": [{
                "name": "output_type",
                "value": fmt or "exe",
            }],
            "selected_os": os_name,
        }
        return self._http_or_cli(
            "generate", "POST",
            payload=payload,
            cli_values={"protocol": protocol, "host": host, "port": port, "os": os_name, "arch": arch, "save": save, "format": fmt},
        )

    def payloads(self):
        """List generated payloads."""
        return self._http_or_cli("payloads", "GET")

    def operators(self):
        """List registered operators."""
        return self._http_or_cli("operators", "GET")

    def operations(self):
        """List operations."""
        return self._http_or_cli("operations", "GET")
