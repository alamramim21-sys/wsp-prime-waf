"""Military-grade / lockdown profile applicator."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class LockdownProfile:
    name: str
    paranoia: int
    mode: str
    anomaly_threshold: int
    challenge_enabled: bool
    enable_honeypot: bool
    enable_prompt_shield: bool
    enable_biometrics: bool
    compliance: str
    notes: str


PROFILES = {
    "lockdown": LockdownProfile(
        name="lockdown",
        paranoia=4,
        mode="enforce",
        anomaly_threshold=3,
        challenge_enabled=True,
        enable_honeypot=True,
        enable_prompt_shield=True,
        enable_biometrics=True,
        compliance="general",
        notes="Maximum paranoia; expect false positives",
    ),
    "pci-dss": LockdownProfile(
        name="pci-dss",
        paranoia=3,
        mode="enforce",
        anomaly_threshold=4,
        challenge_enabled=True,
        enable_honeypot=True,
        enable_prompt_shield=True,
        enable_biometrics=True,
        compliance="pci-dss",
        notes="Cardholder data environment baseline",
    ),
    "paranoid-ai": LockdownProfile(
        name="paranoid-ai",
        paranoia=3,
        mode="enforce",
        anomaly_threshold=3,
        challenge_enabled=True,
        enable_honeypot=True,
        enable_prompt_shield=True,
        enable_biometrics=True,
        compliance="ai-api",
        notes="For LLM/API gateways — prompt injection focus",
    ),
}


def apply_profile(name: str) -> dict[str, Any]:
    p = PROFILES.get(name) or PROFILES["lockdown"]
    return {
        "PARANOIA_LEVEL": p.paranoia,
        "MODE": p.mode,
        "ANOMALY_THRESHOLD": p.anomaly_threshold,
        "CHALLENGE_ENABLED": str(p.challenge_enabled).lower(),
        "ENABLE_HONEYPOT": str(p.enable_honeypot).lower(),
        "profile": p.name,
        "compliance": p.compliance,
        "notes": p.notes,
    }
