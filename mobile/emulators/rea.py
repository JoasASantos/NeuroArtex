"""REA (Remote Emulated Android) adapter for NeuroArtex.

REA (https://github.com/morluto/rea) provides cloud-based Android emulation
with ADB access, suitable for dynamic analysis and instrumentation.

Config keys:
    base_url      – REA server URL
    api_key / api_key_env – API key or env var
    region        – preferred server region
    timeout_seconds – default 300
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request


class REAError(Exception):
    pass


class REABackend:
    def __init__(self, config=None):
        self.config = config or {}
        self.base_url = self.config.get("base_url", os.environ.get("REA_URL", "http://localhost:9090")).rstrip("/")
        env_key = self.config.get("api_key_env")
        self.api_key = os.environ.get(env_key, "") if env_key else self.config.get("api_key", "")
        self.region = self.config.get("region", "auto")
        self.timeout = int(self.config.get("timeout_seconds", 300))

    def _api(self, method, path, payload=None):
        url = self.base_url + path
        headers = {"Accept": "application/json", "User-Agent": "neuroartex-rea/1.0"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as ex:
            raise REAError("REA HTTP %d: %s" % (ex.code, ex.read().decode("utf-8", "replace")[:500]))
        except Exception as ex:
            raise REAError("REA request failed: %s" % ex)

    def provision(self, emu_id, platform="android", image=None, config=None):
        if platform != "android":
            raise REAError("REA only supports Android emulation")
        payload = {
            "name": emu_id,
            "image": image or "android-14",
            "region": self.region,
        }
        if config:
            payload["config"] = config
        result = self._api("POST", "/api/instances", payload=payload)
        instance_id = result.get("instance_id", emu_id)
        return {
            "instance_id": instance_id,
            "platform": "android",
            "region": result.get("region", self.region),
        }

    def start(self, emu_id, connection):
        instance_id = connection.get("instance_id", emu_id)
        result = self._api("POST", "/api/instances/%s/start" % urllib.parse.quote(str(instance_id)))
        return {
            "adb_address": result.get("adb_address", ""),
            "vnc_url": result.get("vnc_url", ""),
            "state": "running",
        }

    def stop(self, emu_id, connection):
        instance_id = connection.get("instance_id", emu_id)
        self._api("POST", "/api/instances/%s/stop" % urllib.parse.quote(str(instance_id)))

    def destroy(self, emu_id, connection):
        instance_id = connection.get("instance_id", emu_id)
        self._api("DELETE", "/api/instances/%s" % urllib.parse.quote(str(instance_id)))

    def install_apk(self, emu_id, apk_path, connection):
        """Upload and install APK on REA instance."""
        instance_id = connection.get("instance_id", emu_id)
        with open(apk_path, "rb") as f:
            apk_data = f.read()
        boundary = "----NeuroArtexREA"
        body = (
            ("--%s\r\n" % boundary).encode()
            + b'Content-Disposition: form-data; name="apk"; filename="app.apk"\r\n'
            + b"Content-Type: application/vnd.android.package-archive\r\n\r\n"
            + apk_data
            + ("\r\n--%s--\r\n" % boundary).encode()
        )
        url = self.base_url + "/api/instances/%s/install" % urllib.parse.quote(str(instance_id))
        headers = {
            "Content-Type": "multipart/form-data; boundary=%s" % boundary,
            "Accept": "application/json",
        }
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as ex:
            raise REAError("install failed: %s" % ex)

    def list_instances(self):
        """List all REA instances."""
        return self._api("GET", "/api/instances")

    def screenshot(self, emu_id, connection):
        """Capture device screenshot."""
        instance_id = connection.get("instance_id", emu_id)
        return self._api("GET", "/api/instances/%s/screenshot" % urllib.parse.quote(str(instance_id)))

    def logcat(self, emu_id, connection, lines=100):
        """Get logcat output from device."""
        instance_id = connection.get("instance_id", emu_id)
        return self._api("GET", "/api/instances/%s/logcat?lines=%d" % (urllib.parse.quote(str(instance_id)), lines))
