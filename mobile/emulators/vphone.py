"""vPhone emulator adapter for NeuroArtex.

vPhone provides virtualized Android/iOS devices for security testing. This
adapter manages instances via vPhone's HTTP API or CLI.

Config keys:
    base_url      – vPhone server URL (e.g. http://localhost:5000)
    api_key / api_key_env – API key or env var
    cli_bin       – path to vphone CLI binary (optional)
    default_image – default device image to use
"""

import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request


class VPhoneError(Exception):
    pass


class VPhoneBackend:
    def __init__(self, config=None):
        self.config = config or {}
        self.base_url = self.config.get("base_url", os.environ.get("VPHONE_URL", "http://localhost:5000")).rstrip("/")
        env_key = self.config.get("api_key_env")
        self.api_key = os.environ.get(env_key, "") if env_key else self.config.get("api_key", "")
        self.cli_bin = self.config.get("cli_bin", "vphone")
        self.default_image = self.config.get("default_image", "android-14-google-apis")
        self.timeout = int(self.config.get("timeout_seconds", 120))

    def _api_request(self, method, path, payload=None):
        url = self.base_url + path
        headers = {"Accept": "application/json", "User-Agent": "neuroartex-vphone/1.0"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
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
            raise VPhoneError("vPhone HTTP %d: %s" % (ex.code, ex.read().decode("utf-8", "replace")[:500]))
        except Exception as ex:
            raise VPhoneError("vPhone request failed: %s" % ex)

    def _cli(self, args, timeout=None):
        try:
            result = subprocess.run(
                [self.cli_bin] + args,
                capture_output=True, text=True, timeout=timeout or self.timeout,
            )
            return {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
        except FileNotFoundError:
            raise VPhoneError("vPhone CLI not found: %s" % self.cli_bin)
        except subprocess.TimeoutExpired:
            raise VPhoneError("vPhone CLI timed out")

    def provision(self, emu_id, platform="android", image=None, config=None):
        image = image or self.default_image
        result = self._api_request("POST", "/api/v1/devices", payload={
            "name": emu_id,
            "platform": platform,
            "image": image,
            "config": config or {},
        })
        device_id = result.get("id", emu_id)
        return {"device_id": device_id, "image": image, "platform": platform}

    def start(self, emu_id, connection):
        device_id = connection.get("device_id", emu_id)
        result = self._api_request("POST", "/api/v1/devices/%s/start" % urllib.parse.quote(str(device_id)))
        adb_addr = result.get("adb_address", "127.0.0.1:5555")
        return {"adb_address": adb_addr, "vnc_port": result.get("vnc_port"), "state": "running"}

    def stop(self, emu_id, connection):
        device_id = connection.get("device_id", emu_id)
        self._api_request("POST", "/api/v1/devices/%s/stop" % urllib.parse.quote(str(device_id)))

    def destroy(self, emu_id, connection):
        device_id = connection.get("device_id", emu_id)
        self._api_request("DELETE", "/api/v1/devices/%s" % urllib.parse.quote(str(device_id)))

    def install_apk(self, emu_id, apk_path, connection):
        device_id = connection.get("device_id", emu_id)
        with open(apk_path, "rb") as f:
            apk_data = f.read()
        boundary = "----NeuroArtexUpload"
        body = (
            ("--%s\r\n" % boundary).encode()
            + b'Content-Disposition: form-data; name="file"; filename="app.apk"\r\n'
            + b"Content-Type: application/vnd.android.package-archive\r\n\r\n"
            + apk_data
            + ("\r\n--%s--\r\n" % boundary).encode()
        )
        url = self.base_url + "/api/v1/devices/%s/install" % urllib.parse.quote(str(device_id))
        headers = {
            "Content-Type": "multipart/form-data; boundary=%s" % boundary,
            "Accept": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as ex:
            raise VPhoneError("install failed: %s" % ex)

    def list_images(self):
        """List available device images."""
        return self._api_request("GET", "/api/v1/images")

    def screenshot(self, emu_id, connection):
        """Take a screenshot of the device screen."""
        device_id = connection.get("device_id", emu_id)
        return self._api_request("GET", "/api/v1/devices/%s/screenshot" % urllib.parse.quote(str(device_id)))
