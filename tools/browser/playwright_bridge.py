"""Playwright browser automation bridge for NeuroArtex.

Provides web application pentest capabilities via Playwright: navigation,
form filling, screenshot capture, network interception, console log capture,
link/form extraction, crawling, and security header analysis.

Uses Playwright's sync API. Requires: playwright (pip install playwright)
and browser binaries (python -m playwright install chromium).
"""

import json
import re
import time
from urllib.parse import urljoin, urlparse


class PlaywrightBridgeError(Exception):
    pass


class PlaywrightBridge:
    def __init__(self, config=None):
        self.config = config or {}
        self._default_browser = self.config.get("browser_type", "chromium")
        self._default_headless = self.config.get("headless", True)
        self._default_proxy = self.config.get("proxy", None)
        self._timeout = int(self.config.get("timeout_ms", 30000))
        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._console_logs = []
        self._network_requests = []

    def _ensure_playwright(self):
        try:
            from playwright.sync_api import sync_playwright
            return sync_playwright
        except ImportError:
            raise PlaywrightBridgeError(
                "playwright not installed: pip install playwright && python -m playwright install chromium"
            )

    def launch(self, browser_type=None, headless=True, proxy=None):
        """Launch a browser instance."""
        if self._browser:
            self.close()
        sync_playwright = self._ensure_playwright()
        self._pw = sync_playwright().start()
        btype = browser_type or self._default_browser
        launcher = getattr(self._pw, btype, None)
        if not launcher:
            raise PlaywrightBridgeError("unknown browser type: %s" % btype)

        launch_kwargs = {"headless": headless}
        effective_proxy = proxy or self._default_proxy
        if effective_proxy:
            launch_kwargs["proxy"] = {"server": effective_proxy}

        self._browser = launcher.launch(**launch_kwargs)
        self._context = self._browser.new_context(
            ignore_https_errors=True,
            user_agent=self.config.get("user_agent", "NeuroArtex-Scanner/1.0"),
        )
        self._page = self._context.new_page()
        self._page.set_default_timeout(self._timeout)

        self._console_logs = []
        self._network_requests = []
        self._page.on("console", lambda msg: self._console_logs.append({
            "type": msg.type, "text": msg.text,
            "location": {"url": msg.location.get("url", ""), "line": msg.location.get("lineNumber", 0)},
        }))
        self._page.on("request", lambda req: self._network_requests.append({
            "method": req.method, "url": req.url,
            "resource_type": req.resource_type,
            "headers": dict(req.headers),
            "timestamp": time.time(),
        }))
        return {"browser": btype, "headless": headless, "proxy": effective_proxy}

    def _require_page(self):
        if not self._page:
            raise PlaywrightBridgeError("browser not launched — call launch() first")

    def navigate(self, url, wait_until="networkidle"):
        """Navigate to a URL and wait for the specified load state."""
        self._require_page()
        try:
            response = self._page.goto(url, wait_until=wait_until, timeout=self._timeout)
            return {
                "url": self._page.url,
                "status": response.status if response else None,
                "title": self._page.title(),
            }
        except Exception as e:
            raise PlaywrightBridgeError("navigation failed: %s" % e)

    def screenshot(self, path=None, full_page=True):
        """Take a screenshot of the current page."""
        self._require_page()
        kwargs = {"full_page": full_page}
        if path:
            kwargs["path"] = path
        data = self._page.screenshot(**kwargs)
        result = {"size": len(data), "full_page": full_page}
        if path:
            result["path"] = path
        return result

    def get_console_logs(self):
        """Return captured console log messages."""
        return list(self._console_logs)

    def get_network_requests(self, filter_pattern=None):
        """Return captured network requests, optionally filtered by URL pattern."""
        reqs = list(self._network_requests)
        if filter_pattern:
            regex = re.compile(filter_pattern, re.IGNORECASE)
            reqs = [r for r in reqs if regex.search(r["url"])]
        return reqs

    def execute_js(self, code):
        """Execute JavaScript in the page context and return the result."""
        self._require_page()
        try:
            return self._page.evaluate(code)
        except Exception as e:
            raise PlaywrightBridgeError("JS execution failed: %s" % e)

    def intercept_requests(self, url_pattern, handler_type="log"):
        """Set up request interception.

        handler_type:
            "log"    — log matching requests (already happens via event listener)
            "block"  — abort matching requests
            "modify" — placeholder for custom modification
        """
        self._require_page()
        if handler_type == "block":
            def route_handler(route):
                route.abort()
            self._page.route(url_pattern, route_handler)
        elif handler_type == "modify":
            def route_handler(route):
                route.continue_(headers={**route.request.headers, "X-NeuroArtex": "intercepted"})
            self._page.route(url_pattern, route_handler)
        return {"pattern": url_pattern, "handler": handler_type}

    def fill_form(self, selectors_values):
        """Fill form fields. selectors_values: {css_selector: value}."""
        self._require_page()
        filled = {}
        for selector, value in selectors_values.items():
            try:
                self._page.fill(selector, value)
                filled[selector] = True
            except Exception as e:
                filled[selector] = "error: %s" % e
        return {"filled": filled}

    def click(self, selector):
        """Click an element by CSS selector."""
        self._require_page()
        try:
            self._page.click(selector, timeout=self._timeout)
            return {"clicked": selector, "url": self._page.url}
        except Exception as e:
            raise PlaywrightBridgeError("click failed on '%s': %s" % (selector, e))

    def extract_links(self):
        """Extract all links from the current page."""
        self._require_page()
        return self._page.evaluate("""
            () => Array.from(document.querySelectorAll('a[href]')).map(a => ({
                href: a.href, text: a.innerText.trim().substring(0, 100),
                rel: a.rel || '', target: a.target || ''
            }))
        """)

    def extract_forms(self):
        """Extract all forms with their inputs from the current page."""
        self._require_page()
        return self._page.evaluate("""
            () => Array.from(document.querySelectorAll('form')).map(form => ({
                action: form.action || '', method: form.method || 'get', id: form.id || '',
                inputs: Array.from(form.querySelectorAll('input, select, textarea')).map(el => ({
                    tag: el.tagName.toLowerCase(), type: el.type || '', name: el.name || '',
                    id: el.id || '', value: el.value || '', placeholder: el.placeholder || '',
                    required: el.required || false
                }))
            }))
        """)

    def crawl(self, base_url, max_depth=3, max_pages=100):
        """Simple spider: crawl from base_url collecting pages and links."""
        self._require_page()
        visited = set()
        queue = [(base_url, 0)]
        results = []
        base_domain = urlparse(base_url).netloc

        while queue and len(visited) < max_pages:
            url, depth = queue.pop(0)
            if url in visited or depth > max_depth:
                continue
            parsed = urlparse(url)
            if parsed.netloc != base_domain:
                continue
            visited.add(url)
            try:
                resp = self.navigate(url, wait_until="domcontentloaded")
                links = self.extract_links()
                forms = self.extract_forms()
                results.append({
                    "url": url, "depth": depth, "status": resp.get("status"),
                    "title": resp.get("title", ""),
                    "links_count": len(links), "forms_count": len(forms),
                    "forms": forms,
                })
                for link in links:
                    href = link.get("href", "")
                    if href and not href.startswith(("javascript:", "mailto:", "tel:", "#")):
                        abs_url = urljoin(url, href).split("#")[0].split("?")[0]
                        if abs_url not in visited:
                            queue.append((abs_url, depth + 1))
            except PlaywrightBridgeError:
                results.append({"url": url, "depth": depth, "error": "failed to load"})

        return {"pages_crawled": len(results), "results": results}

    def check_headers(self, url):
        """Analyze security headers of a URL."""
        self._require_page()
        response = self._page.goto(url, wait_until="commit", timeout=self._timeout)
        if not response:
            raise PlaywrightBridgeError("no response from %s" % url)
        headers = response.headers
        security_headers = {
            "strict-transport-security": headers.get("strict-transport-security"),
            "content-security-policy": headers.get("content-security-policy"),
            "x-content-type-options": headers.get("x-content-type-options"),
            "x-frame-options": headers.get("x-frame-options"),
            "x-xss-protection": headers.get("x-xss-protection"),
            "referrer-policy": headers.get("referrer-policy"),
            "permissions-policy": headers.get("permissions-policy"),
            "cross-origin-opener-policy": headers.get("cross-origin-opener-policy"),
            "cross-origin-resource-policy": headers.get("cross-origin-resource-policy"),
            "cross-origin-embedder-policy": headers.get("cross-origin-embedder-policy"),
        }
        missing = [h for h, v in security_headers.items() if v is None]
        present = {h: v for h, v in security_headers.items() if v is not None}
        score = int((len(present) / len(security_headers)) * 100)
        return {
            "url": url, "status": response.status,
            "present": present, "missing": missing,
            "score": score, "all_headers": dict(headers),
        }

    def wait_for_selector(self, selector, timeout=None):
        """Wait for an element to appear in the DOM."""
        self._require_page()
        self._page.wait_for_selector(selector, timeout=timeout or self._timeout)
        return {"found": selector}

    def get_cookies(self):
        """Get all cookies for the current context."""
        self._require_page()
        return self._context.cookies()

    def set_cookie(self, name, value, domain, path="/", secure=False, http_only=False):
        """Set a cookie."""
        self._require_page()
        self._context.add_cookies([{
            "name": name, "value": value, "domain": domain,
            "path": path, "secure": secure, "httpOnly": http_only,
        }])
        return {"set": name, "domain": domain}

    def close(self):
        """Close browser and clean up."""
        try:
            if self._page:
                self._page.close()
        except Exception:
            pass
        try:
            if self._context:
                self._context.close()
        except Exception:
            pass
        try:
            if self._browser:
                self._browser.close()
        except Exception:
            pass
        try:
            if self._pw:
                self._pw.stop()
        except Exception:
            pass
        self._page = None
        self._context = None
        self._browser = None
        self._pw = None
        self._console_logs = []
        self._network_requests = []
        return {"closed": True}
