"""Session / cookie consistency — flag sudden IP or UA changes on same session cookie."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from redis.asyncio import Redis


@dataclass
class SessionResult:
    suspicious: bool = False
    signals: list[str] = field(default_factory=list)
    score: int = 0


class SessionTracker:
    def __init__(self, redis: Redis, ttl: int = 86_400):
        self.redis = redis
        self.ttl = ttl

    async def check(self, session_id: Optional[str], ip: str, ua: str) -> SessionResult:
        r = SessionResult()
        if not session_id or len(session_id) < 8:
            return r
        key = f"wsp:sess:{session_id[:64]}"
        try:
            prev = await self.redis.hgetall(key)
            if not prev:
                await self.redis.hset(key, mapping={"ip": ip, "ua": ua[:200]})
                await self.redis.expire(key, self.ttl)
                return r
            if prev.get("ip") and prev["ip"] != ip:
                r.suspicious = True
                r.signals.append("session-ip-change")
                r.score += 25
            if prev.get("ua") and prev["ua"] != ua[:200]:
                r.suspicious = True
                r.signals.append("session-ua-change")
                r.score += 20
            # update last seen
            await self.redis.hset(key, mapping={"ip": ip, "ua": ua[:200]})
            await self.redis.expire(key, self.ttl)
        except Exception:
            pass
        return r
