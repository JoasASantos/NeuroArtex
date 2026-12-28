"""Enhanced HTTP request collection and analysis toolkit for penetration testing."""

import subprocess
import json
import re
import time
import random
import urllib.parse
import hashlib
import os
from typing import Optional, Dict, List, Any


class HTTPToolkit:
    """Enhanced HTTP request collection and analysis toolkit for penetration testing."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.history: List[Dict[str, Any]] = []
        self.session_cookies: Dict[str, str] = {}
        self.default_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
        }
        self.proxy = self.config.get("proxy")

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
        json_data: Optional[Dict[str, Any]] = None,
        follow_redirects: bool = True,
        timeout: int = 30,
        auth: Optional[tuple] = None,
        cookies: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Send HTTP request with full control and capture response details."""
        stats_fmt = (
            "%{http_code}|%{time_total}|%{size_download}|%{redirect_url}"
            "|%{content_type}|%{ssl_verify_result}|%{remote_ip}|%{remote_port}"
        )
        cmd = ["curl", "-s", "-w", "\n---STATS---\n" + stats_fmt, "-D-"]

        if method != "GET":
            cmd.extend(["-X", method])

        all_headers = {**self.default_headers, **(headers or {})}
        for k, v in all_headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

        if data:
            cmd.extend(["-d", data])
        elif json_data:
            cmd.extend(["-H", "Content-Type: application/json", "-d", json.dumps(json_data)])

        if follow_redirects:
            cmd.extend(["-L", "--max-redirs", "10"])

        if timeout:
            cmd.extend(["--max-time", str(timeout)])

        if auth:
            cmd.extend(["-u", f"{auth[0]}:{auth[1]}"])

        all_cookies = {**self.session_cookies, **(cookies or {})}
        if all_cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in all_cookies.items())
            cmd.extend(["-b", cookie_str])

        p = proxy or self.proxy
        if p:
            cmd.extend(["--proxy", p])

        cmd.extend(["-k", url])

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
            output = result.stdout

            parts = output.split("\n---STATS---\n")
            raw_response = parts[0] if parts else ""
            stats = parts[1].strip().split("|") if len(parts) > 1 else []

            header_body = raw_response.split("\r\n\r\n", 1)
            resp_headers_raw = header_body[0] if header_body else ""
            body = header_body[1] if len(header_body) > 1 else ""

            resp_headers: Dict[str, str] = {}
            for line in resp_headers_raw.split("\r\n"):
                if ": " in line:
                    k, v = line.split(": ", 1)
                    resp_headers[k.lower()] = v

            new_cookies: Dict[str, str] = {}
            for line in resp_headers_raw.split("\r\n"):
                if line.lower().startswith("set-cookie:"):
                    cookie_val = line.split(":", 1)[1].strip().split(";")[0]
                    if "=" in cookie_val:
                        ck, cv = cookie_val.split("=", 1)
                        new_cookies[ck.strip()] = cv.strip()
                        self.session_cookies[ck.strip()] = cv.strip()

            response = {
                "url": url,
                "method": method,
                "status_code": int(stats[0]) if stats else 0,
                "time": float(stats[1]) if len(stats) > 1 else 0,
                "size": int(stats[2]) if len(stats) > 2 else 0,
                "redirect_url": stats[3] if len(stats) > 3 and stats[3] else None,
                "content_type": stats[4] if len(stats) > 4 else "",
                "ssl_verify": stats[5] if len(stats) > 5 else "",
                "remote_ip": stats[6] if len(stats) > 6 else "",
                "remote_port": stats[7] if len(stats) > 7 else "",
                "headers": resp_headers,
                "cookies": new_cookies,
                "body": body[:50000],
                "body_length": len(body),
                "body_hash": hashlib.sha256(body.encode()).hexdigest()[:16],
            }

            self.history.append(response)
            return response
        except subprocess.TimeoutExpired:
            return {"url": url, "error": "timeout", "status_code": 0}
        except Exception as e:
            return {"url": url, "error": str(e), "status_code": 0}

    def get(self, url: str, **kwargs) -> Dict[str, Any]:
        return self.request(url, "GET", **kwargs)

    def post(self, url: str, **kwargs) -> Dict[str, Any]:
        return self.request(url, "POST", **kwargs)

    def put(self, url: str, **kwargs) -> Dict[str, Any]:
        return self.request(url, "PUT", **kwargs)

    def delete(self, url: str, **kwargs) -> Dict[str, Any]:
        return self.request(url, "DELETE", **kwargs)

    def head(self, url: str, **kwargs) -> Dict[str, Any]:
        return self.request(url, "HEAD", **kwargs)

    def options(self, url: str, **kwargs) -> Dict[str, Any]:
        return self.request(url, "OPTIONS", **kwargs)

    def patch(self, url: str, **kwargs) -> Dict[str, Any]:
        return self.request(url, "PATCH", **kwargs)

    def analyze_security_headers(self, url: str) -> Dict[str, Any]:
        """Analyze security headers of a URL."""
        resp = self.get(url)
        headers = resp.get("headers", {})

        security_headers = {
            "strict-transport-security": {
                "present": False,
                "value": "",
                "recommendation": "Add HSTS with max-age >= 31536000 and includeSubDomains",
            },
            "content-security-policy": {
                "present": False,
                "value": "",
                "recommendation": "Implement CSP to prevent XSS",
            },
            "x-content-type-options": {
                "present": False,
                "value": "",
                "recommendation": "Add 'nosniff' to prevent MIME sniffing",
            },
            "x-frame-options": {
                "present": False,
                "value": "",
                "recommendation": "Add DENY or SAMEORIGIN to prevent clickjacking",
            },
            "x-xss-protection": {
                "present": False,
                "value": "",
                "recommendation": "Add '1; mode=block'",
            },
            "referrer-policy": {
                "present": False,
                "value": "",
                "recommendation": "Add 'strict-origin-when-cross-origin' or 'no-referrer'",
            },
            "permissions-policy": {
                "present": False,
                "value": "",
                "recommendation": "Restrict browser features",
            },
            "cross-origin-opener-policy": {
                "present": False,
                "value": "",
                "recommendation": "Add 'same-origin'",
            },
            "cross-origin-resource-policy": {
                "present": False,
                "value": "",
                "recommendation": "Add 'same-origin'",
            },
            "cross-origin-embedder-policy": {
                "present": False,
                "value": "",
                "recommendation": "Add 'require-corp'",
            },
        }

        missing = []
        present = []
        for header, info in security_headers.items():
            if header in headers:
                info["present"] = True
                info["value"] = headers[header]
                present.append(header)
            else:
                missing.append(header)

        score = len(present) / len(security_headers) * 100

        grade = "F"
        if score >= 80:
            grade = "A"
        elif score >= 60:
            grade = "B"
        elif score >= 40:
            grade = "C"
        elif score >= 20:
            grade = "D"

        return {
            "url": url,
            "status_code": resp.get("status_code"),
            "score": round(score, 1),
            "grade": grade,
            "present": present,
            "missing": missing,
            "details": security_headers,
            "server": headers.get("server", "unknown"),
            "powered_by": headers.get("x-powered-by", "unknown"),
        }

    def discover_endpoints(self, base_url: str, wordlist: Optional[List[str]] = None) -> Dict[str, Any]:
        """Discover endpoints by fuzzing common paths."""
        default_paths = [
            "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
            "/api", "/api/v1", "/api/v2", "/api/docs", "/api/swagger",
            "/swagger.json", "/openapi.json", "/graphql", "/graphiql",
            "/admin", "/administrator", "/login", "/register", "/signup",
            "/dashboard", "/panel", "/console", "/debug",
            "/.env", "/.git/HEAD", "/.svn/entries", "/wp-config.php.bak",
            "/config.json", "/config.yml", "/settings.json",
            "/backup", "/backup.zip", "/backup.sql",
            "/phpinfo.php", "/server-status", "/server-info",
            "/.htaccess", "/web.config", "/crossdomain.xml",
            "/actuator", "/actuator/health", "/actuator/env",
            "/metrics", "/health", "/status", "/info",
        ]
        paths = wordlist or default_paths
        found = []
        errors = []

        for path in paths:
            url = base_url.rstrip("/") + path
            resp = self.get(url, follow_redirects=False, timeout=5)
            status = resp.get("status_code", 0)
            if status in (200, 201, 301, 302, 401, 403):
                found.append({
                    "path": path,
                    "status": status,
                    "size": resp.get("size", 0),
                    "content_type": resp.get("content_type", ""),
                    "redirect": resp.get("redirect_url"),
                })
            elif resp.get("error"):
                errors.append({"path": path, "error": resp["error"]})

        return {
            "base_url": base_url,
            "total_checked": len(paths),
            "found": len(found),
            "endpoints": found,
            "errors": len(errors),
        }

    def collect_technologies(self, url: str) -> Dict[str, Any]:
        """Identify technologies used by analyzing headers, cookies, and HTML."""
        resp = self.get(url)
        headers = resp.get("headers", {})
        body = resp.get("body", "")

        techs: List[Dict[str, str]] = []

        if "server" in headers:
            techs.append({"name": headers["server"], "category": "server", "source": "header"})
        if "x-powered-by" in headers:
            techs.append({"name": headers["x-powered-by"], "category": "framework", "source": "header"})

        js_patterns = {
            "React": [r"react", r"_react", r"__NEXT_DATA__"],
            "Vue.js": [r"vue\.js", r"__vue__", r"v-cloak"],
            "Angular": [r"ng-version", r"angular", r"ng-app"],
            "jQuery": [r"jquery", r"jQuery"],
            "Next.js": [r"__NEXT_DATA__", r"_next/static"],
            "Nuxt.js": [r"__NUXT__", r"_nuxt/"],
            "Svelte": [r"svelte"],
            "WordPress": [r"wp-content", r"wp-includes", r"wordpress"],
            "Drupal": [r"drupal", r"sites/default"],
            "Laravel": [r"laravel", r"XSRF-TOKEN"],
            "Django": [r"csrfmiddlewaretoken", r"django"],
            "Rails": [r"X-Request-Id", r"action_dispatch"],
            "ASP.NET": [r"__VIEWSTATE", r"asp\.net", r"\.aspx"],
            "PHP": [r"\.php", r"PHPSESSID"],
        }

        combined = body + str(headers)
        for tech, patterns in js_patterns.items():
            for pattern in patterns:
                if re.search(pattern, combined, re.IGNORECASE):
                    techs.append({"name": tech, "category": "technology", "source": "pattern"})
                    break

        return {
            "url": url,
            "technologies": techs,
            "total": len(techs),
        }

    def parameter_discovery(self, url: str, params: Optional[List[str]] = None) -> Dict[str, Any]:
        """Discover hidden parameters by testing common names."""
        default_params = [
            "id", "page", "search", "q", "query", "s", "keyword",
            "user", "username", "email", "name", "password", "pass",
            "token", "key", "api_key", "apikey", "secret",
            "debug", "test", "admin", "verbose", "v", "output", "format",
            "callback", "jsonp", "redirect", "url", "next", "return",
            "file", "path", "dir", "include", "template",
            "action", "cmd", "command", "exec", "func", "method",
            "sort", "order", "limit", "offset", "start", "count",
            "lang", "language", "locale", "currency",
            "category", "type", "status", "filter",
        ]

        test_params = params or default_params
        baseline = self.get(url)
        baseline_hash = baseline.get("body_hash", "")
        baseline_size = baseline.get("size", 0)

        reflected: List[Dict[str, Any]] = []
        different_response: List[Dict[str, Any]] = []

        for param in test_params:
            canary = f"neuroartex{random.randint(1000, 9999)}"
            sep = "&" if "?" in url else "?"
            test_url = f"{url}{sep}{param}={canary}"
            resp = self.get(test_url, timeout=5)

            status = resp.get("status_code", 0)
            if status in (200, 301, 302):
                body = resp.get("body", "")
                if canary in body:
                    reflected.append({"param": param, "reflected": True, "status": status})
                elif (
                    resp.get("body_hash") != baseline_hash
                    or abs(resp.get("size", 0) - baseline_size) > 50
                ):
                    different_response.append({
                        "param": param,
                        "status": status,
                        "size_diff": resp.get("size", 0) - baseline_size,
                    })

        return {
            "url": url,
            "tested": len(test_params),
            "reflected_params": reflected,
            "different_response_params": different_response,
            "total_found": len(reflected) + len(different_response),
        }

    def cors_check(self, url: str) -> Dict[str, Any]:
        """Check CORS configuration for misconfigurations."""
        parsed = urllib.parse.urlparse(url)
        tests = [
            {"origin": "https://evil.com", "name": "arbitrary_origin"},
            {"origin": "null", "name": "null_origin"},
            {
                "origin": f"{parsed.scheme}://evil.{parsed.netloc}",
                "name": "subdomain_prefix",
            },
        ]

        results = []
        for test in tests:
            resp = self.get(url, headers={"Origin": test["origin"]})
            acao = resp.get("headers", {}).get("access-control-allow-origin", "")
            acac = resp.get("headers", {}).get("access-control-allow-credentials", "")

            vulnerable = False
            if acao == test["origin"]:
                vulnerable = True
            elif acao == "*" and acac.lower() == "true":
                vulnerable = True

            results.append({
                "test": test["name"],
                "origin_sent": test["origin"],
                "acao": acao,
                "acac": acac,
                "vulnerable": vulnerable,
            })

        return {
            "url": url,
            "tests": results,
            "has_vulnerability": any(r["vulnerable"] for r in results),
        }

    def get_history(self) -> List[Dict[str, Any]]:
        """Return request/response history."""
        return [
            {
                "url": r["url"],
                "method": r["method"],
                "status": r["status_code"],
                "time": r["time"],
                "size": r["size"],
            }
            for r in self.history
        ]

    def clear_history(self) -> None:
        """Clear request history."""
        self.history.clear()

    def export_history(self, fmt: str = "json") -> str:
        """Export history in various formats."""
        if fmt == "json":
            return json.dumps(self.get_history(), indent=2)
        if fmt == "csv":
            lines = ["url,method,status,time,size"]
            for r in self.history:
                lines.append(
                    f"{r['url']},{r['method']},{r['status_code']},{r['time']},{r['size']}"
                )
            return "\n".join(lines)
        return ""
