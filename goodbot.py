"""Good bot verification via reverse DNS (Googlebot, Bingbot, etc.)."""
from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass
from typing import Optional

GOOD_BOT_DOMAINS = {
    "googlebot": (".googlebot.com", ".google.com"),
    "bingbot": (".search.msn.com",),
    "slurp": (".crawl.yahoo.net",),
    "duckduckbot": (".duckduckgo.com",),
    "baiduspider": (".baidu.com", ".baidu.jp"),
    "yandexbot": (".yandex.ru", ".yandex.net", ".yandex.com"),
}


@dataclass
class GoodBotResult:
    verified: bool = False
    candidate: str = ""
    rdns: str = ""


def _detect_candidate(ua: str) -> Optional[str]:
    ual = ua.lower()
    for name in GOOD_BOT_DOMAINS:
        if name in ual:
            return name
    return None


async def verify_good_bot(ip: str, ua: str, timeout: float = 1.5) -> GoodBotResult:
    """Forward-confirmed reverse DNS for known crawlers."""
    result = GoodBotResult()
    cand = _detect_candidate(ua)
    if not cand:
        return result
    result.candidate = cand
    suffixes = GOOD_BOT_DOMAINS[cand]

    def _rdns() -> str:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host.lower()
        except Exception:
            return ""

    loop = asyncio.get_event_loop()
    try:
        host = await asyncio.wait_for(loop.run_in_executor(None, _rdns), timeout)
    except Exception:
        return result
    result.rdns = host
    if not host:
        return result
    if not any(host.endswith(sfx) for sfx in suffixes):
        return result

    # Forward confirm
    def _fwd() -> bool:
        try:
            return ip in socket.gethostbyname_ex(host)[2]
        except Exception:
            return False

    try:
        ok = await asyncio.wait_for(loop.run_in_executor(None, _fwd), timeout)
    except Exception:
        ok = False
    result.verified = ok
    return result
