"""Credential stuffing / ATO signals + disposable email detection."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from redis.asyncio import Redis

# High-churn disposable email domains (sample; extend via feed)
DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "tempmail.com", "throwaway.email",
    "yopmail.com", "trashmail.com", "10minutemail.com", "getnada.com",
    "temp-mail.org", "fakeinbox.com", "discard.email", "maildrop.cc",
}

EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)")
LOGIN_PATHS = re.compile(r"/(?:login|signin|auth|oauth|session|account/login|wp-login)", re.I)
SIGNUP_PATHS = re.compile(r"/(?:signup|register|join|create-account|wp-signup)", re.I)


@dataclass
class CredentialResult:
    score: int = 0
    signals: list[str] = field(default_factory=list)
    disposable_email: bool = False


class CredentialGuard:
    def __init__(self, redis: Redis):
        self.redis = redis

    async def inspect(
        self,
        path: str,
        body_text: str,
        params: dict[str, list[str]],
        client_ip: str,
    ) -> CredentialResult:
        r = CredentialResult()
        emails = set(EMAIL_RE.findall(body_text or ""))
        for vals in (params or {}).values():
            for v in vals:
                emails.update(EMAIL_RE.findall(v))

        for domain in emails:
            if domain.lower() in DISPOSABLE_DOMAINS:
                r.disposable_email = True
                r.signals.append(f"disposable-email:{domain.lower()}")
                r.score += 30
                break

        # Credential stuffing: many distinct username attempts from same IP
        if LOGIN_PATHS.search(path):
            user = None
            for key in ("username", "email", "user", "login"):
                if key in (params or {}) and params[key]:
                    user = params[key][0][:128]
                    break
            if user:
                key = f"wsp:cred:{client_ip}"
                try:
                    await self.redis.sadd(key, user)
                    await self.redis.expire(key, 3600)
                    n = await self.redis.scard(key)
                    if n >= 8:
                        r.signals.append(f"credential-stuffing:{n}-users")
                        r.score += min(40, n * 3)
                except Exception:
                    pass

        if SIGNUP_PATHS.search(path) and r.disposable_email:
            r.signals.append("fake-signup-disposable")
            r.score += 15

        return r
