"""IP reputation — Redis feeds + live AbuseIPDB + Spamhaus."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from redis.asyncio import Redis

from .intel.abuseipdb import AbuseIPDBClient, AbuseResult
from .intel.spamhaus import SpamhausClient, SpamhausResult

REP_KEY = "wsp:feed:reputation"
TOR_KEY = "wsp:feed:tor"
VPN_KEY = "wsp:feed:vpn"


@dataclass
class ReputationResult:
    listed: bool = False
    sources: list[str] = field(default_factory=list)
    score: int = 0
    abuse_confidence: int = 0
    details: dict = field(default_factory=dict)


class Reputation:
    def __init__(
        self,
        redis: Redis,
        abuseipdb_key: str = "",
        abuse_min_confidence: int = 50,
        enable_spamhaus_dnsbl: bool = True,
        enable_spamhaus_drop: bool = True,
    ):
        self.redis = redis
        self.abuse = AbuseIPDBClient(redis, abuseipdb_key, abuse_min_confidence) if abuseipdb_key else None
        self.spamhaus = SpamhausClient(redis, enable_spamhaus_dnsbl, enable_spamhaus_drop)

    async def check(self, ip: str) -> ReputationResult:
        r = ReputationResult()
        if not ip or ip in ("127.0.0.1", "::1", "unknown"):
            return r

        try:
            if await self.redis.sismember(REP_KEY, ip):
                r.listed = True
                r.sources.append("local-reputation-feed")
                r.score += 40
            if await self.redis.sismember(TOR_KEY, ip):
                r.sources.append("tor")
                r.score += 25
                r.listed = True
            if await self.redis.sismember(VPN_KEY, ip):
                r.sources.append("vpn")
                r.score += 15
        except Exception:
            pass

        if self.abuse:
            ab: AbuseResult = await self.abuse.check(ip)
            if ab.abuse_confidence:
                r.abuse_confidence = ab.abuse_confidence
                r.details["abuseipdb"] = {
                    "confidence": ab.abuse_confidence,
                    "reports": ab.total_reports,
                    "isp": ab.isp,
                    "usage": ab.usage_type,
                    "country": ab.country,
                }
            if ab.listed:
                r.listed = True
                r.sources.append("abuseipdb")
            r.score = max(r.score, ab.raw_score if ab.listed else ab.raw_score // 2)

        sh: SpamhausResult = await self.spamhaus.check(ip)
        if sh.listed:
            r.listed = True
            r.sources.extend(sh.sources)
            r.score = max(r.score, sh.raw_score)
            r.details["spamhaus"] = sh.sources

        r.score = min(100, r.score)
        return r
