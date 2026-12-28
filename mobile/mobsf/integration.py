"""MobSF (Mobile Security Framework) integration for NeuroArtex.

Provides a client for MobSF's REST API to perform static and dynamic analysis
of Android APKs/AABs/source zips and iOS IPAs. Requires a running MobSF
instance (default http://localhost:8000) and an API key.

Environment:
    MOBSF_URL     – MobSF base URL (default http://localhost:8000)
    MOBSF_API_KEY – REST API key (shown on MobSF home page)
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request


class MobSFError(Exception):
    pass


class MobSFClient:
    def __init__(self, base_url=None, api_key=None):
        self.base_url = (base_url or os.environ.get("MOBSF_URL", "http://localhost:8000")).rstrip("/")
        self.api_key = api_key or os.environ.get("MOBSF_API_KEY", "")
        if not self.api_key:
            raise MobSFError("MOBSF_API_KEY is required")

    def _request(self, method, path, data=None, files=None, timeout=120):
        url = self.base_url + path
        headers = {"Authorization": self.api_key}

        if files:
            boundary = "----NeuroArtexBoundary"
            body_parts = []
            for field_name, (filename, filedata, content_type) in files.items():
                body_parts.append(("--%s\r\n" % boundary).encode())
                body_parts.append(('Content-Disposition: form-data; name="%s"; filename="%s"\r\n' % (field_name, filename)).encode())
                body_parts.append(("Content-Type: %s\r\n\r\n" % content_type).encode())
                body_parts.append(filedata if isinstance(filedata, bytes) else filedata.encode())
                body_parts.append(b"\r\n")
            if data:
                for k, v in data.items():
                    body_parts.append(("--%s\r\n" % boundary).encode())
                    body_parts.append(('Content-Disposition: form-data; name="%s"\r\n\r\n' % k).encode())
                    body_parts.append(str(v).encode())
                    body_parts.append(b"\r\n")
            body_parts.append(("--%s--\r\n" % boundary).encode())
            body = b"".join(body_parts)
            headers["Content-Type"] = "multipart/form-data; boundary=%s" % boundary
        elif data:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = None

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    return {"raw": raw}
        except urllib.error.HTTPError as ex:
            raise MobSFError("MobSF HTTP %d: %s" % (ex.code, ex.read().decode("utf-8", "replace")[:500]))
        except Exception as ex:
            raise MobSFError("MobSF request failed: %s" % ex)

    def upload(self, file_path):
        """Upload an APK/IPA/ZIP for analysis. Returns scan hash."""
        filename = os.path.basename(file_path)
        with open(file_path, "rb") as f:
            data = f.read()
        content_type = "application/octet-stream"
        if filename.endswith(".apk"):
            content_type = "application/vnd.android.package-archive"
        elif filename.endswith(".ipa"):
            content_type = "application/octet-stream"
        result = self._request("POST", "/api/v1/upload", files={"file": (filename, data, content_type)})
        return result

    def scan(self, scan_hash, scan_type="apk", rescan=False):
        """Start static analysis on an uploaded file."""
        data = {"hash": scan_hash, "scan_type": scan_type}
        if rescan:
            data["re_scan"] = "1"
        return self._request("POST", "/api/v1/scan", data=data)

    def report_json(self, scan_hash):
        """Get the JSON report for a completed scan."""
        return self._request("POST", "/api/v1/report_json", data={"hash": scan_hash})

    def scorecard(self, scan_hash):
        """Get security scorecard for a scan."""
        return self._request("POST", "/api/v1/scorecard", data={"hash": scan_hash})

    def view_source(self, scan_hash, file_path, scan_type="apk"):
        """View decompiled source of a specific file."""
        return self._request("POST", "/api/v1/view_source", data={
            "hash": scan_hash, "file": file_path, "type": scan_type,
        })

    def search(self, scan_hash, query):
        """Search in decompiled source code."""
        return self._request("POST", "/api/v1/search", data={"hash": scan_hash, "query": query})

    # --- Dynamic Analysis ---

    def dynamic_start(self, scan_hash, identifier=""):
        """Start dynamic analysis. Requires an emulator/device."""
        data = {"hash": scan_hash}
        if identifier:
            data["identifier"] = identifier
        return self._request("POST", "/api/v1/dynamic/start_analysis", data=data, timeout=300)

    def dynamic_stop(self, scan_hash):
        """Stop dynamic analysis and collect results."""
        return self._request("POST", "/api/v1/dynamic/stop_analysis", data={"hash": scan_hash}, timeout=120)

    def dynamic_report(self, scan_hash):
        """Get dynamic analysis report."""
        return self._request("POST", "/api/v1/dynamic/report_json", data={"hash": scan_hash})

    def frida_instrument(self, scan_hash, default_hooks=True, auxiliary_hooks="", frida_code=""):
        """Run Frida instrumentation during dynamic analysis."""
        data = {
            "hash": scan_hash,
            "default_hooks": "1" if default_hooks else "0",
        }
        if auxiliary_hooks:
            data["auxiliary_hooks"] = auxiliary_hooks
        if frida_code:
            data["frida_code"] = frida_code
        return self._request("POST", "/api/v1/frida/instrument", data=data)

    def frida_get_dependencies(self, scan_hash):
        """List Frida scripts and hooks available."""
        return self._request("POST", "/api/v1/frida/get_dependencies", data={"hash": scan_hash})

    def api_monitor(self, scan_hash):
        """Get API monitoring results from dynamic analysis."""
        return self._request("POST", "/api/v1/frida/api_monitor", data={"hash": scan_hash})

    # --- Utilities ---

    def recent_scans(self, page=1, page_size=10):
        """List recent scans."""
        return self._request("POST", "/api/v1/scans", data={"page": page, "page_size": page_size})

    def delete_scan(self, scan_hash):
        """Delete a scan and its data."""
        return self._request("POST", "/api/v1/delete_scan", data={"hash": scan_hash})

    def compare(self, hash1, hash2):
        """Compare two scans."""
        return self._request("POST", "/api/v1/compare", data={"hash1": hash1, "hash2": hash2})

    def pdf_report(self, scan_hash):
        """Generate PDF report (returns binary)."""
        return self._request("POST", "/api/v1/download_pdf", data={"hash": scan_hash})
