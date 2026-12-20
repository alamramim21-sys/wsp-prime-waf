"""Trusted-proxy-aware client IP extraction."""
from __future__ import annotations

import ipaddress


def resolve_client_ip(peer: str, forwarded_for: str, trusted_proxy_cidrs: str) -> str:
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return "unknown"

    trusted = []
    for item in trusted_proxy_cidrs.split(","):
        item = item.strip()
        if item:
            try:
                trusted.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                continue

    if any(peer_ip in net for net in trusted):
        chain = []
        for item in forwarded_for.split(","):
            try:
                chain.append(ipaddress.ip_address(item.strip()))
            except ValueError:
                continue
        chain.append(peer_ip)
        for candidate in reversed(chain):
            if not any(candidate in net for net in trusted):
                return str(candidate)
    return str(peer_ip)


def is_trusted_proxy(peer: str, trusted_proxy_cidrs: str) -> bool:
    """Return true only for an explicitly configured proxy peer."""
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    for item in (trusted_proxy_cidrs or "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            if peer_ip in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False
