"""Basic response inspection & virtual patching hooks.

- Strip dangerous headers
- Detect leaked stack traces / debug info in response body (sample)
- Virtual patch: inject security headers
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

STACK_LEAK = re.compile(
    r"(?:Traceback \(most recent call last\)|Exception in thread|"
    r"at [\w.$]+\([\w.]+\.java:\d+\)|SQLSTATE\[|pg_query\(|mysql_fetch)",
    re.I,
)

SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
    "x-xss-protection": "0",
}


@dataclass
class ResponseResult:
    findings: list[str] = field(default_factory=list)
    patch_headers: dict[str, str] = field(default_factory=dict)
    score: int = 0


def inspect_response(status: int, headers: dict[str, str], body: bytes, max_sample: int = 64_000) -> ResponseResult:
    r = ResponseResult()
    r.patch_headers = dict(SECURITY_HEADERS)

    # Remove potentially sensitive server tokens (virtual patch)
    for h in list(headers.keys()):
        if h.lower() in ("server", "x-powered-by", "x-aspnet-version"):
            r.findings.append(f"strip-header:{h.lower()}")

    sample = body[:max_sample].decode("utf-8", "replace")
    if status >= 500 and STACK_LEAK.search(sample):
        r.findings.append("stack-trace-leak")
        r.score += 20

    return r


def apply_response_patches(
    headers: dict[str, str],
    patch: ResponseResult,
    strip_server_tokens: bool = True,
) -> dict[str, str]:
    out = dict(headers)
    if strip_server_tokens:
        for h in list(out.keys()):
            if h.lower() in ("server", "x-powered-by", "x-aspnet-version"):
                del out[h]
    for k, v in patch.patch_headers.items():
        out.setdefault(k, v)
    return out
