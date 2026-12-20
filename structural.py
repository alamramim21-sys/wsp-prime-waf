"""Structural request checks: smuggling, header injection, size limits, method/CT allowlist, unicode path."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote


@dataclass
class StructuralResult:
    block: bool = False
    reason: str = ""
    findings: list[str] = field(default_factory=list)
    score: int = 0

    def fail(self, reason: str, score: int = 5) -> None:
        self.block = True
        self.reason = reason
        self.findings.append(reason)
        self.score += score


_OVERLONG_UTF8 = re.compile(
    r"%c0%af|%c1%9c|%c0%ae|%e0%80%af|%f0%80%80%af|%c0%2f|%c0%5c",
    re.I,
)
_NULL_BYTE = re.compile(r"%00|\\x00|\x00", re.I)
_TRAVERSAL = re.compile(r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.%2e/|%2e\./)", re.I)
# Path/query CRLF — raw, percent-encoded, multi-encoded, and unicode line separators
_CRLF_IN_PATH = re.compile(
    r"(?:"
    r"\r|\n|"                       # raw CR/LF (post-decode ASGI path)
    r"%0[da]|"                      # %0d / %0a
    r"%25(?:25)*0[da]|"             # %250d / %250a / deeper
    r"%e2%80%[aA][89]"              # UTF-8 U+2028 / U+2029
    r")",
    re.I,
)
_CRLF_HEADER_INJECT = re.compile(
    r"(?:%0[da]|%25(?:25)*0[da]|[\r\n])+(?:\s|%20|%09)*"
    r"(?:set-cookie|location|content-(?:type|length)|x-[\w-]+|http/1|refresh|\bcc\s*:|\bbcc\s*:)",
    re.I,
)


def check_structural(
    method: str,
    path: str,
    query: str,
    headers: dict[str, str],
    body: bytes,
    *,
    max_body: int,
    max_headers: int,
    max_header_value: int,
    max_path: int,
    max_query: int,
    allowed_methods: set[str],
    allowed_content_types: set[str],
    enable_smuggling: bool = True,
    raw_path: str = "",
) -> StructuralResult:
    r = StructuralResult()
    h = {k.strip().lower(): v for k, v in headers.items()}

    # Method allowlist
    if method.upper() not in allowed_methods:
        r.fail(f"method-not-allowed:{method}", 5)

    # Path / query length
    if len(path) > max_path:
        r.fail("path-too-long", 5)
    if len(query) > max_query:
        r.fail("query-too-long", 4)

    # Header count / size — stricter
    if len(headers) > max_headers:
        r.fail("too-many-headers", 5)
    for k, v in headers.items():
        if len(v) > max_header_value:
            r.fail("header-value-too-long", 6)
            break
        # Header injection (CR/LF/NULL in values)
        if "\r" in v or "\n" in v or "\x00" in v:
            r.fail("header-injection", 10)
        # Suspicious header names with control chars
        if any(c in k for c in "\r\n\x00"):
            r.fail("header-name-injection", 10)

    # Content-Length consistency / body size
    if len(body) > max_body:
        r.fail("body-too-large", 5)

    cl = h.get("content-length")
    te = h.get("transfer-encoding", "").lower()

    if enable_smuggling:
        if cl is not None and "chunked" in te:
            r.fail("smuggling-cl-te", 10)
        if te.count("chunked") > 1 or ("," in te and "chunked" in te):
            r.fail("smuggling-te-te", 10)
        cl_vals = [v for k, v in headers.items() if k.lower() == "content-length"]
        if len(cl_vals) > 1 and len(set(x.strip() for x in cl_vals)) > 1:
            r.fail("smuggling-duplicate-cl", 10)
        # Obfuscated header names (`Transfer-Encoding ` / tab) are a classic desync trick
        if any(k != k.strip() or k.startswith(("\t", " ")) for k in headers):
            r.fail("smuggling-header-name-whitespace", 10)
        if te and te.strip() not in ("chunked", "identity", "gzip", "deflate"):
            r.fail("smuggling-te-obfuscated", 10)
        if cl is not None and not cl.strip().isdigit():
            r.fail("smuggling-cl-malformed", 10)
        if path.startswith("http://") or path.startswith("https://"):
            r.fail("absolute-uri-path", 6)

    # Content-Type allowlist (only when body present)
    if body and allowed_content_types:
        ct = h.get("content-type", "").split(";")[0].strip().lower()
        if ct and ct not in allowed_content_types and not any(ct.startswith(a) for a in allowed_content_types):
            # soft signal only unless clearly malicious
            pass

    # --- Advanced path attacks ---
    path_l = path.lower()
    full = path + "?" + query if query else path

    # Null byte in path/query
    if _NULL_BYTE.search(full) or "\x00" in path or "\x00" in query:
        r.fail("null-byte-path", 8)

    # Path-based CRLF / HTTP response splitting
    # Inspect decoded path AND ASGI raw_path (percent-encoded on the wire).
    # HTTP servers often truncate decoded path at CR/LF, so %0d/%0a in raw_path is required.
    path_candidates = [path]
    if raw_path and raw_path != path:
        path_candidates.append(raw_path)
    full_candidates = [full]
    if raw_path:
        full_candidates.append(raw_path + (("?" + query) if query else ""))

    crlf_path_hit = False
    crlf_inject_hit = False
    for p in path_candidates:
        if not p:
            continue
        if _CRLF_IN_PATH.search(p) or "\r" in p or "\n" in p:
            crlf_path_hit = True
            break
        try:
            dec = unquote(unquote(p))
            if "\r" in dec or "\n" in dec or _CRLF_IN_PATH.search(dec):
                crlf_path_hit = True
                break
        except Exception:
            pass
    if not crlf_path_hit:
        for f in full_candidates:
            if not f:
                continue
            if _CRLF_HEADER_INJECT.search(f):
                crlf_inject_hit = True
                break
            try:
                dec_full = unquote(unquote(f))
                if _CRLF_HEADER_INJECT.search(dec_full):
                    crlf_inject_hit = True
                    break
                if ("\r" in dec_full or "\n" in dec_full) and any(
                    k in dec_full.lower()
                    for k in ("set-cookie", "location:", "content-type", "\ncc:", "\nbcc:")
                ):
                    crlf_inject_hit = True
                    break
            except Exception:
                pass
    if crlf_path_hit:
        r.fail("crlf-path", 10)
    elif crlf_inject_hit:
        r.fail("crlf-injection", 10)

    # Overlong UTF-8 / unicode traversal
    if _OVERLONG_UTF8.search(full):
        r.fail("unicode-overlong-path", 8)

    # Classic traversal after light decode
    try:
        decoded = unquote(unquote(path))
        if ".." in decoded.replace("\\", "/") and any(
            seg in decoded.lower() for seg in ("etc/passwd", "etc\\passwd", "windows/win.ini", "boot.ini", "proc/self")
        ):
            r.fail("path-traversal-sensitive", 7)
        elif _TRAVERSAL.search(path) or _TRAVERSAL.search(decoded):
            r.score += 3  # soft signal; rules may also catch
            r.findings.append("path-traversal-signal")
    except Exception:
        pass

    # Double-encoded traversal
    if "%252e" in path_l or "%252f" in path_l or "%255c" in path_l:
        r.fail("double-encoded-traversal", 6)

    # Header-only XSS / JS URI (hard block)
    dangerous_hdrs = (
        "referer", "referrer", "origin", "x-forwarded-for",
        "x-forwarded-host", "x-original-url", "x-rewrite-url",
        "cookie", "x-requested-with",
    )
    for name in dangerous_hdrs:
        val = h.get(name, "")
        if not val:
            continue
        vl = val.lower()
        if "javascript:" in vl or "vbscript:" in vl or "data:text/html" in vl:
            r.fail("header-xss-js-uri", 10)
            break
        if "<script" in vl or "onerror=" in vl or "onload=" in vl or "<svg" in vl:
            r.fail("header-xss-payload", 10)
            break

    return r
