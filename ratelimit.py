from __future__ import annotations

import time
from typing import Optional
from redis.asyncio import Redis


class RateLimiter:
    SCRIPT = """
    local n = redis.call('INCR', KEYS[1])
    if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
    return n
    """

    def __init__(self, redis: Redis):
        self.redis = redis

    async def count(self, key: str, window: int = 60) -> int:
        bucket = int(time.time() // window)
        return int(await self.redis.eval(self.SCRIPT, 1, f"wsp:rl:{key}:{bucket}", str(window * 2)))

    async def is_banned(self, identity: str) -> bool:
        return bool(await self.redis.exists(f"wsp:ban:{identity}"))

    async def ban(self, identity: str, seconds: int) -> None:
        await self.redis.setex(f"wsp:ban:{identity}", seconds, "1")

    async def record_violation(self, identity: str, ban_after: int, ban_seconds: int) -> bool:
        key = f"wsp:viol:{identity}"
        n = await self.redis.incr(key)
        if n == 1:
            await self.redis.expire(key, 3600)
        if n >= ban_after:
            await self.ban(identity, ban_seconds)
            await self.redis.delete(key)
            return True
        return False

    async def adaptive_limit(self, base: int, client_ip: str) -> int:
        viol = await self.redis.get(f"wsp:viol:{client_ip}")
        if viol and int(viol) >= 2:
            return max(10, base // 3)
        return base


class IPManager:
    def __init__(self, redis: Redis):
        self.redis = redis

    async def opinion(self, ip: str) -> Optional[bool]:
        if await self.redis.sismember("wsp:allowlist", ip):
            return True
        if await self.redis.sismember("wsp:blocklist", ip):
            return False
        return None

    async def add_allow(self, ip: str) -> None:
        await self.redis.sadd("wsp:allowlist", ip)
        await self.redis.srem("wsp:blocklist", ip)

    async def add_block(self, ip: str) -> None:
        await self.redis.sadd("wsp:blocklist", ip)
        await self.redis.srem("wsp:allowlist", ip)

    async def remove(self, ip: str) -> None:
        await self.redis.srem("wsp:allowlist", ip)
        await self.redis.srem("wsp:blocklist", ip)

    async def lists(self) -> dict:
        return {
            "allowlist": sorted(await self.redis.smembers("wsp:allowlist")),
            "blocklist": sorted(await self.redis.smembers("wsp:blocklist")),
        }
