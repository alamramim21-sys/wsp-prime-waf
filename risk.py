"""Unified risk score across all signals."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RiskResult:
    score: int
    action: str  # allow | challenge | block
    reasons: list[str]


def compute_risk(
    anomaly_score: int = 0,
    bot_score: int = 0,
    structural_score: int = 0,
    honeypot_hits: list | None = None,
    max_severity: str = "NONE",
    geo_score: int = 0,
    fp_score: int = 0,
    session_score: int = 0,
    cred_score: int = 0,
    rep_score: int = 0,
    ml_score: int = 0,
    shared_score: int = 0,
    *,
    challenge_threshold: int = 60,
    block_threshold: int = 90,
) -> RiskResult:
    reasons: list[str] = []
    score = 0
    honeypot_hits = honeypot_hits or []

    score += min(50, anomaly_score * 4)
    if anomaly_score:
        reasons.append(f"anomaly:{anomaly_score}")

    score += int(bot_score * 0.50)
    if bot_score >= 35:
        reasons.append(f"bot:{bot_score}")
        # Missing/anonymous or tool-like client signals are not proof of an
        # attack, so challenge them instead of hard-blocking legitimate clients.
        score = max(score, challenge_threshold)

    score += min(25, structural_score * 3)
    if structural_score:
        reasons.append(f"structural:{structural_score}")

    if honeypot_hits:
        score += 50
        reasons.extend([str(h) for h in honeypot_hits])

    score += min(25, geo_score)
    if geo_score:
        reasons.append(f"geo:{geo_score}")

    score += min(20, fp_score)
    if fp_score:
        reasons.append(f"fingerprint:{fp_score}")

    score += min(25, session_score)
    if session_score:
        reasons.append(f"session:{session_score}")

    score += min(35, cred_score)
    if cred_score:
        reasons.append(f"credential:{cred_score}")

    score += min(40, rep_score)
    if rep_score:
        reasons.append(f"reputation:{rep_score}")

    score += int(ml_score * 0.3)
    if ml_score >= 50:
        reasons.append(f"ml:{ml_score}")

    if max_severity == "CRITICAL":
        score = max(score, 95)
        reasons.append("critical-severity")

    score = min(100, score)
    if score >= block_threshold or max_severity == "CRITICAL":
        action = "block"
    elif score >= challenge_threshold:
        action = "challenge"
    else:
        action = "allow"
    return RiskResult(score=score, action=action, reasons=reasons)
