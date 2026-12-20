"""GeoIP / ASN / datacenter / Tor / VPN detection.

Uses optional MaxMind GeoLite2 MMDB if GEOIP_DB_PATH is set.
Falls back to embedded datacenter ASN set + Redis-cached Tor/VPN lists.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# Common cloud / hosting ASNs (non-exhaustive, high-signal for bot scoring)
DATACENTER_ASNS = {
    16509, 14618, 15169, 13335, 8075, 63949, 14061, 20473, 16276, 24940,
    31898, 45102, 36351, 60068, 51167, 62567, 12876, 46606, 8560, 197695,
}

TOR_LIST_KEY = "wsp:feed:tor"
VPN_LIST_KEY = "wsp:feed:vpn"


@dataclass
class GeoResult:
    country: str = ""
    asn: int = 0
    as_org: str = ""
    is_datacenter: bool = False
    is_tor: bool = False
    is_vpn: bool = False
    signals: list[str] = field(default_factory=list)
    score: int = 0  # contribution to bot/risk


class GeoASN:
    def __init__(self, redis=None, geoip_db_path: str = ""):
        self.redis = redis
        self.reader = None
        if geoip_db_path and Path(geoip_db_path).is_file():
            try:
                import geoip2.database  # optional dependency
                self.reader = geoip2.database.Reader(geoip_db_path)
            except Exception:
                self.reader = None

    async def lookup(self, ip: str) -> GeoResult:
        r = GeoResult()
        if not ip or ip in ("unknown", "127.0.0.1", "::1"):
            return r

        # MaxMind if available
        if self.reader:
            try:
                city = self.reader.city(ip)
                r.country = city.country.iso_code or ""
            except Exception:
                pass
            try:
                asn = self.reader.asn(ip)
                r.asn = int(asn.autonomous_system_number or 0)
                r.as_org = asn.autonomous_system_organization or ""
            except Exception:
                pass

        if r.asn in DATACENTER_ASNS or any(
            x in (r.as_org or "").lower()
            for x in ("amazon", "google", "digitalocean", "linode", "ovh", "hetzner", "cloudflare", "microsoft", "alibaba")
        ):
            r.is_datacenter = True
            r.signals.append("datacenter-asn")
            r.score += 15

        if self.redis:
            try:
                if await self.redis.sismember(TOR_LIST_KEY, ip):
                    r.is_tor = True
                    r.signals.append("tor-exit")
                    r.score += 35
                if await self.redis.sismember(VPN_LIST_KEY, ip):
                    r.is_vpn = True
                    r.signals.append("vpn-ip")
                    r.score += 20
            except Exception:
                pass

        return r
