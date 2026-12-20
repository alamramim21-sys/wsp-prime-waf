"""TLS / header-order / headless browser fingerprint signals + JA3 spoof guard.

JA3/JA4: only trusted when injected by a configured edge (TRUSTED_PROXY / edge header).
Client-supplied X-JA3 without trusted proxy is treated as spoof attempt.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field


BROWSER_ORDER_HINTS = [
    ("host", "user-agent", "accept"),
    ("user-agent", "accept", "accept-language"),
]

# Hex JA3 hash shape
_JA3_HASH_RE = re.compile(r"^[a-f0-9]{32}$", re.I)
# Classic JA3 string: version,ciphers,exts,curves,formats
_JA3_STRING_RE = re.compile(r"^\d+,[0-9\-]+,[0-9\-]+,[0-9\-]+,[0-9\-]+$")


@dataclass
class FingerprintResult:
    ja3: str = ""
    ja4: str = ""
    header_order_score: int = 0
    headless_signals: list[str] = field(default_factory=list)
    score: int = 0
    signals: list[str] = field(default_factory=list)
    ja3_spoof: bool = False


def _looks_like_ja3(value: str) -> bool:
    v = value.strip()
    if not v:
        return False
    if _JA3_HASH_RE.match(v):
        return True
    if _JA3_STRING_RE.match(v):
        return True
    # comma-rich fingerprint-ish
    if v.count(",") >= 3 and len(v) < 512:
        return True
    return False


def analyze_headers(
    headers: dict[str, str],
    *,
    from_trusted_proxy: bool = False,
    require_edge_ja3: bool = False,
    native_ja3: str = "",
    native_ja4: str = "",
    native_ja3_string: str = "",
) -> FingerprintResult:
    """Analyze fingerprint signals.

    from_trusted_proxy: True when client IP came through TRUSTED_PROXY_CIDRS
        (or direct loopback). Only then do we trust X-JA3 / X-JA4 headers.
    require_edge_ja3: if True and no JA3 from edge, add mild signal (optional).
    """
    r = FingerprintResult()
    keys = [k.lower() for k in headers.keys()]
    h = {k.lower(): v for k, v in headers.items()}

    from .tls_ja3 import ja3_from_header_value

    raw_ja3 = h.get("x-ja3") or h.get("ja3") or ""
    raw_hash = h.get("x-ja3-hash") or h.get("x-ja3_hash") or ""
    raw_ja4 = h.get("x-ja4") or h.get("ja4") or ""

    client_sent_ja3 = bool(raw_ja3 or raw_hash or raw_ja4)

    # Native JA3/JA4 (computed in-process from ClientHello) always trusted
    if native_ja3 or native_ja4:
        r.ja3 = native_ja3 or r.ja3
        r.ja4 = native_ja4 or r.ja4
        r.signals.append("ja3-native")
        if native_ja4:
            r.signals.append("ja4-native")

    if client_sent_ja3 and not from_trusted_proxy:
        # Client is trying to inject JA3 — classic spoof
        r.ja3_spoof = True
        r.score += 40
        r.signals.append("ja3-spoof-untrusted")
        # Do NOT accept the value
    elif client_sent_ja3 and from_trusted_proxy:
        j = ja3_from_header_value(raw_ja3 or raw_hash)
        r.ja3 = j.ja3_hash or j.ja3_string
        if j.ja3_string or j.ja3_hash:
            r.signals.append("ja3-edge")
        r.ja4 = raw_ja4
        # Sanity: malformed JA3 from "edge" is still suspicious
        if raw_ja3 and not _looks_like_ja3(raw_ja3) and not _looks_like_ja3(raw_hash):
            r.score += 15
            r.signals.append("ja3-malformed")
    elif require_edge_ja3 and not client_sent_ja3:
        r.signals.append("ja3-missing")
        r.score += 5

    ua = h.get("user-agent", "")
    for sig, points, label in [
        ("HeadlessChrome", 30, "headless-chrome"),
        ("PhantomJS", 30, "phantomjs"),
        ("Selenium", 25, "selenium"),
        ("Puppeteer", 25, "puppeteer"),
        ("Playwright", 25, "playwright"),
    ]:
        if sig.lower() in ua.lower():
            r.headless_signals.append(label)
            r.score += points
            r.signals.append(label)

    if "chrome" in ua.lower() and "sec-ch-ua" not in h:
        r.score += 12
        r.signals.append("chrome-without-sec-ch-ua")

    if "accept" in h and "text/html" in h.get("accept", ""):
        if "user-agent" in keys and "accept" in keys:
            if keys.index("accept") < keys.index("user-agent"):
                r.header_order_score += 10
                r.signals.append("header-order-accept-before-ua")
        if "accept-language" not in h:
            r.header_order_score += 8

    r.score = min(100, r.score + r.header_order_score)
    return r


BROWSER_FP_SCRIPT = r"""
(function(){
  try {
    var fp = {
      screen: screen.width+"x"+screen.height+"x"+screen.colorDepth,
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
      lang: navigator.language,
      platform: navigator.platform,
      hw: navigator.hardwareConcurrency||0,
      touch: navigator.maxTouchPoints||0,
      webgl: (function(){
        try {
          var c=document.createElement('canvas');
          var g=c.getContext('webgl')||c.getContext('experimental-webgl');
          if(!g) return '';
          var di=g.getExtension('WEBGL_debug_renderer_info');
          return di?g.getParameter(di.UNMASKED_RENDERER_WEBGL):'';
        } catch(e){ return ''; }
      })()
    };
    var s=JSON.stringify(fp);
    document.cookie="wsp_bfp="+btoa(unescape(encodeURIComponent(s))).slice(0,120)+";path=/;SameSite=Lax;max-age=86400";
  } catch(e){}
})();
"""
