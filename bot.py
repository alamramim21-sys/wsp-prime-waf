"""Bot / anonymous scoring + honeypot + good-bot stubs."""
from __future__ import annotations

import re
from dataclasses import dataclass, field


TOOL_UA = re.compile(
    r"(?:sqlmap|nikto|nmap|masscan|zgrab|python-requests|curl/|wget/|scrapy|"
    r"httpclient|go-http|java/|libwww|python-urllib|aiohttp|httpx|mechanize|"
    r"phantomjs|headless|puppeteer|playwright|selenium|burp|owasp|zap|"
    r"dirbuster|gobuster|ffuf|wfuzz|nuclei|httpx/|feroxbuster)",
    re.I,
)
GOOD_BOT_UA = re.compile(
    r"(?:googlebot|bingbot|slurp|duckduckbot|baiduspider|yandexbot|facebookexternalhit|twitterbot|linkedinbot|applebot|semrushbot)",
    re.I,
)
ANON_UA = re.compile(
    r"(?:^$|^-$|mozilla/4\.0$|mozilla/5\.0$|unknown|anonymous|scanner|bot\b|crawler|spider)",
    re.I,
)
PROBE_PATHS = (
    "/.env", "/wp-admin", "/phpmyadmin", "/actuator", "/.git", "/vendor/",
    "/debug", "/console", "/server-status", "/.aws", "/config.json",
    "/wp-login", "/xmlrpc.php", "/admin", "/manager", "/solr",
)


@dataclass
class BotResult:
    score: int = 0
    signals: list[str] = field(default_factory=list)
    is_good_bot_candidate: bool = False

    def add(self, points: int, signal: str) -> None:
        self.score = min(100, self.score + points)
        self.signals.append(signal)


def score_bot(method: str, headers: dict[str, str], path: str) -> BotResult:
    r = BotResult()
    h = {k.lower(): v for k, v in headers.items()}
    ua = h.get("user-agent", "")

    if GOOD_BOT_UA.search(ua):
        r.is_good_bot_candidate = True
        r.add(0, "good-bot-ua")
        return r

    # Missing / empty / anonymous UA
    if not ua or ua.strip() in ("-", "", "null", "undefined"):
        r.add(35, "missing-ua")
    elif ANON_UA.search(ua) and len(ua) < 40:
        r.add(28, "anonymous-ua")
    elif TOOL_UA.search(ua):
        r.add(50, "tool-like-ua")

    # Browser fingerprint signals
    if "accept" not in h:
        r.add(15, "missing-accept")
    if "accept-language" not in h and method in ("GET", "POST", "PUT", "PATCH"):
        r.add(12, "missing-accept-language")
    if "accept-encoding" not in h:
        r.add(8, "missing-accept-encoding")

    has_sec = any(k.startswith("sec-fetch-") for k in h)
    if not has_sec and "text/html" in h.get("accept", ""):
        r.add(12, "html-without-sec-fetch")

    # No modern client hints at all → more anonymous
    client_hints = ("sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform")
    if not any(c in h for c in client_hints) and "mozilla" in ua.lower() and "chrome" not in ua.lower() and "firefox" not in ua.lower():
        r.add(8, "missing-client-hints")

    # Connection / upgrade anomalies often seen in scanners
    if h.get("connection", "").lower() == "close" and method == "GET" and not has_sec:
        r.add(5, "connection-close-no-sec")

    pl = path.lower()
    for p in PROBE_PATHS:
        if p in pl:
            r.add(22, f"probe:{p}")
            break

    # High entropy short path + missing UA often = scanner
    if r.score >= 30 and len(path) > 60 and " " not in path:
        r.add(8, "long-path-with-bot-signals")

    return r


def check_honeypot(params: dict[str, list[str]], path: str) -> list[str]:
    """Trap fields/paths that humans should never fill."""
    hits = []
    trap_fields = {"website", "url2", "fax", "company_url", "hp_field", "wsp_hp", "phone2", "address2"}
    for name, vals in params.items():
        if name.lower() in trap_fields and any(v.strip() for v in vals):
            hits.append(f"honeypot-field:{name}")
    if path.rstrip("/").endswith(("/wsp-trap", "/.wsp-honeypot", "/hidden-admin-trap")):
        hits.append("honeypot-path")
    return hits
