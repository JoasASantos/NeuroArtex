"""Chrome DevTools Protocol (CDP) client for NeuroArtex.

Connects to Chrome/Chromium via the remote debugging protocol to interact
with pages: navigate, evaluate JS, capture network traffic, take screenshots,
read console messages, manipulate cookies, and intercept requests.

No pip dependencies — uses stdlib urllib and json for HTTP, and a minimal
WebSocket implementation for CDP commands over the debugging WebSocket.

Launch Chrome with: chrome --remote-debugging-port=9222
"""

import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request


class DevToolsError(Exception):
    pass


class _CDPWebSocket:
    """Minimal WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, url, timeout=30):
        self.timeout = timeout
        self._sock = None
        self._lock = threading.Lock()
        self._msg_id = 0
        self._pending = {}
        self._events = []
        self._running = False
        self._reader_thread = None
        self._connect(url)

    def _connect(self, url):
        if not url.startswith("ws://") and not url.startswith("wss://"):
            raise DevToolsError("invalid WebSocket URL: %s" % url)
        is_ssl = url.startswith("wss://")
        url_body = url[6:] if is_ssl else url[5:]
        parts = url_body.split("/", 1)
        host_port = parts[0]
        path = "/" + parts[1] if len(parts) > 1 else "/"
        if ":" in host_port:
            host, port = host_port.rsplit(":", 1)
            port = int(port)
        else:
            host = host_port
            port = 443 if is_ssl else 80

        self._sock = socket.create_connection((host, port), timeout=self.timeout)
        if is_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._sock = ctx.wrap_socket(self._sock, server_hostname=host)

        key = base64.b64encode(os.urandom(16)).decode()
        handshake = (
            "GET %s HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n" % (path, host, port, key)
        )
        self._sock.sendall(handshake.encode())
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise DevToolsError("WebSocket handshake failed: connection closed")
            response += chunk
        if b"101" not in response.split(b"\r\n")[0]:
            raise DevToolsError("WebSocket handshake rejected: %s" % response.split(b"\r\n")[0].decode())

        self._running = True
        self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader_thread.start()

    def _recv_exact(self, n):
        data = b""
        while len(data) < n:
            chunk = self._sock.recv(n - len(data))
            if not chunk:
                raise DevToolsError("WebSocket closed")
            data += chunk
        return data

    def _reader_loop(self):
        try:
            while self._running:
                self._sock.settimeout(1.0)
                try:
                    header = self._recv_exact(2)
                except socket.timeout:
                    continue
                except (OSError, DevToolsError):
                    break
                opcode = header[0] & 0x0F
                masked = bool(header[1] & 0x80)
                length = header[1] & 0x7F
                if length == 126:
                    length = struct.unpack(">H", self._recv_exact(2))[0]
                elif length == 127:
                    length = struct.unpack(">Q", self._recv_exact(8))[0]
                if masked:
                    mask = self._recv_exact(4)
                payload = self._recv_exact(length)
                if masked:
                    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                if opcode == 0x08:
                    self._running = False
                    break
                if opcode == 0x01:
                    try:
                        msg = json.loads(payload.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if "id" in msg:
                        self._pending[msg["id"]] = msg
                    else:
                        self._events.append(msg)
        except Exception:
            self._running = False

    def _send_frame(self, data):
        payload = data.encode("utf-8") if isinstance(data, str) else data
        mask_key = os.urandom(4)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        frame = bytearray()
        frame.append(0x81)
        length = len(payload)
        if length < 126:
            frame.append(0x80 | length)
        elif length < 65536:
            frame.append(0x80 | 126)
            frame.extend(struct.pack(">H", length))
        else:
            frame.append(0x80 | 127)
            frame.extend(struct.pack(">Q", length))
        frame.extend(mask_key)
        frame.extend(masked)
        with self._lock:
            self._sock.sendall(bytes(frame))

    def send_command(self, method, params=None, timeout=30):
        self._msg_id += 1
        msg_id = self._msg_id
        msg = {"id": msg_id, "method": method}
        if params:
            msg["params"] = params
        self._send_frame(json.dumps(msg))
        deadline = time.time() + timeout
        while time.time() < deadline:
            if msg_id in self._pending:
                resp = self._pending.pop(msg_id)
                if "error" in resp:
                    raise DevToolsError("CDP error: %s" % resp["error"].get("message", resp["error"]))
                return resp.get("result", {})
            time.sleep(0.05)
        raise DevToolsError("CDP command timed out: %s" % method)

    def get_events(self, method=None, clear=False):
        if method:
            evts = [e for e in self._events if e.get("method") == method]
        else:
            evts = list(self._events)
        if clear:
            if method:
                self._events = [e for e in self._events if e.get("method") != method]
            else:
                self._events.clear()
        return evts

    def close(self):
        self._running = False
        try:
            self._send_frame(b"")
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass


class DevToolsClient:
    def __init__(self, config=None):
        self.config = config or {}
        self.host = self.config.get("host", "127.0.0.1")
        self.port = int(self.config.get("port", 9222))
        self._ws = None
        self._network_enabled = False
        self._console_enabled = False

    def _http_get(self, path):
        url = "http://%s:%d%s" % (self.host, self.port, path)
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                return json.loads(resp.read().decode())
        except (urllib.error.URLError, ConnectionRefusedError) as e:
            raise DevToolsError(
                "cannot reach Chrome DevTools at %s:%d — launch Chrome with "
                "--remote-debugging-port=%d" % (self.host, self.port, self.port)
            )

    def list_targets(self):
        """List available debugging targets (tabs)."""
        return self._http_get("/json/list")

    def connect(self, url=None):
        """Connect to a debugging target via WebSocket.

        If url is None, connects to the first available page target.
        """
        if self._ws:
            self.close()
        if url:
            ws_url = url
        else:
            targets = self.list_targets()
            page_targets = [t for t in targets if t.get("type") == "page"]
            if not page_targets:
                raise DevToolsError("no page targets found — open a tab in Chrome first")
            ws_url = page_targets[0].get("webSocketDebuggerUrl")
            if not ws_url:
                raise DevToolsError("target has no webSocketDebuggerUrl")
        self._ws = _CDPWebSocket(ws_url, timeout=int(self.config.get("timeout_seconds", 30)))
        return {"connected": ws_url}

    def _require_ws(self):
        if not self._ws:
            raise DevToolsError("not connected — call connect() first")

    def navigate(self, url):
        """Navigate the page to a URL."""
        self._require_ws()
        result = self._ws.send_command("Page.navigate", {"url": url})
        time.sleep(0.5)
        return result

    def get_dom(self):
        """Get the DOM tree as a flattened list of nodes."""
        self._require_ws()
        result = self._ws.send_command("DOM.getDocument", {"depth": -1, "pierce": True})
        return result

    def evaluate_js(self, expression):
        """Evaluate a JavaScript expression in the page context."""
        self._require_ws()
        result = self._ws.send_command("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": True,
        })
        remote_obj = result.get("result", {})
        if remote_obj.get("type") == "undefined":
            return None
        return remote_obj.get("value", remote_obj)

    def get_cookies(self):
        """Get all cookies for the current page."""
        self._require_ws()
        result = self._ws.send_command("Network.getCookies")
        return result.get("cookies", [])

    def set_cookie(self, name, value, domain, path="/", secure=False, http_only=False):
        """Set a cookie."""
        self._require_ws()
        return self._ws.send_command("Network.setCookie", {
            "name": name, "value": value, "domain": domain,
            "path": path, "secure": secure, "httpOnly": http_only,
        })

    def enable_console(self):
        """Enable console message collection."""
        self._require_ws()
        self._ws.send_command("Console.enable")
        self._ws.send_command("Runtime.enable")
        self._console_enabled = True

    def get_console_messages(self):
        """Get collected console messages. Call enable_console() first."""
        self._require_ws()
        if not self._console_enabled:
            self.enable_console()
            time.sleep(0.5)
        events = self._ws.get_events("Console.messageAdded", clear=True)
        runtime_events = self._ws.get_events("Runtime.consoleAPICalled", clear=True)
        messages = []
        for e in events:
            msg = e.get("params", {}).get("message", {})
            messages.append({
                "level": msg.get("level"), "text": msg.get("text"),
                "url": msg.get("url"), "line": msg.get("line"),
            })
        for e in runtime_events:
            params = e.get("params", {})
            args = params.get("args", [])
            text = " ".join(str(a.get("value", a.get("description", ""))) for a in args)
            messages.append({"level": params.get("type"), "text": text})
        return messages

    def enable_network(self):
        """Enable network request collection."""
        self._require_ws()
        self._ws.send_command("Network.enable")
        self._network_enabled = True

    def capture_network(self, duration_seconds=10):
        """Capture network requests for a duration. Call enable_network() first."""
        self._require_ws()
        if not self._network_enabled:
            self.enable_network()
        self._ws.get_events("Network.requestWillBeSent", clear=True)
        self._ws.get_events("Network.responseReceived", clear=True)
        time.sleep(duration_seconds)
        requests = self._ws.get_events("Network.requestWillBeSent", clear=True)
        responses = self._ws.get_events("Network.responseReceived", clear=True)
        result_reqs = []
        for e in requests:
            req = e.get("params", {}).get("request", {})
            result_reqs.append({
                "request_id": e.get("params", {}).get("requestId"),
                "url": req.get("url"), "method": req.get("method"),
                "headers": req.get("headers", {}),
            })
        result_resps = {}
        for e in responses:
            resp = e.get("params", {}).get("response", {})
            result_resps[e.get("params", {}).get("requestId", "")] = {
                "status": resp.get("status"), "url": resp.get("url"),
                "mime_type": resp.get("mimeType"),
                "headers": resp.get("headers", {}),
            }
        for r in result_reqs:
            rid = r.pop("request_id", "")
            if rid in result_resps:
                r["response"] = result_resps[rid]
        return {"duration": duration_seconds, "requests": result_reqs}

    def take_screenshot(self, format="png", quality=None):
        """Take a screenshot of the current page, returned as base64."""
        self._require_ws()
        params = {"format": format}
        if quality is not None:
            params["quality"] = quality
        result = self._ws.send_command("Page.captureScreenshot", params)
        return {"format": format, "data_length": len(result.get("data", "")), "data": result.get("data")}

    def save_screenshot(self, path, format="png"):
        """Take a screenshot and save to a file."""
        result = self.take_screenshot(format=format)
        data = base64.b64decode(result["data"])
        with open(path, "wb") as f:
            f.write(data)
        return {"path": path, "size": len(data)}

    def get_security_state(self):
        """Get the security state of the current page."""
        self._require_ws()
        self._ws.send_command("Security.enable")
        time.sleep(0.5)
        events = self._ws.get_events("Security.securityStateChanged", clear=True)
        if events:
            return events[-1].get("params", {})
        return self._ws.send_command("Security.getSecurityState", {})

    def emulate_device(self, width, height, user_agent, mobile=False, device_scale_factor=1):
        """Emulate a device with specific screen dimensions and user agent."""
        self._require_ws()
        self._ws.send_command("Emulation.setDeviceMetricsOverride", {
            "width": width, "height": height,
            "deviceScaleFactor": device_scale_factor, "mobile": mobile,
        })
        self._ws.send_command("Emulation.setUserAgentOverride", {"userAgent": user_agent})
        return {"width": width, "height": height, "mobile": mobile, "user_agent": user_agent}

    def intercept_requests(self, patterns):
        """Enable request interception for URL patterns.

        patterns: list of {"urlPattern": "*.js", "requestStage": "Request"}
        Events appear via get_events("Fetch.requestPaused").
        """
        self._require_ws()
        self._ws.send_command("Fetch.enable", {"patterns": patterns})
        return {"intercepting": patterns}

    def continue_intercepted(self, request_id, url=None, method=None, headers=None):
        """Continue an intercepted request, optionally modifying it."""
        self._require_ws()
        params = {"requestId": request_id}
        if url:
            params["url"] = url
        if method:
            params["method"] = method
        if headers:
            params["headers"] = [{"name": k, "value": v} for k, v in headers.items()]
        return self._ws.send_command("Fetch.continueRequest", params)

    def fail_intercepted(self, request_id, reason="Failed"):
        """Fail an intercepted request."""
        self._require_ws()
        return self._ws.send_command("Fetch.failRequest", {
            "requestId": request_id, "errorReason": reason,
        })

    def get_page_source(self):
        """Get the current page's HTML source."""
        self._require_ws()
        result = self._ws.send_command("DOM.getDocument")
        node_id = result.get("root", {}).get("nodeId")
        if node_id:
            outer = self._ws.send_command("DOM.getOuterHTML", {"nodeId": node_id})
            return outer.get("outerHTML", "")
        return ""

    def close(self):
        """Disconnect from the DevTools WebSocket."""
        if self._ws:
            self._ws.close()
            self._ws = None
        self._network_enabled = False
        self._console_enabled = False
        return {"closed": True}
