"""Rule engine with anomaly scoring, paranoia levels, exclusions,
expression language, managed rulesets and virtual patches."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, unquote
import ipaddress
import re
from typing import Any

import yaml

from .expression import evaluate_expression
from .normalize import normalize, normalize_path, _b64_candidates
from .safe_regex import SafeRegex

log = logging.getLogger("wsp.engine")


# Headers whose values are inspected like request parameters (attack payloads are
# routinely delivered in Cookie / Referer / X-* / custom headers). Standard negotiation
# and credential headers are skipped to avoid noise.
_SKIP_HEADER_VALUES = {
    "host", "accept", "accept-encoding", "accept-language", "connection", "content-length",
    "content-type", "cache-control", "pragma", "upgrade-insecure-requests", "if-modified-since",
    "if-none-match", "authorization", "origin", "te", "dnt", "range", "if-range", "upgrade",
}
_ARG_TARGETS = {"uri", "body", "query", "args"}


@dataclass
class Rule:
    id: str
    msg: str
    severity: str
    score: int
    phase: str
    targets: list[str]
    pattern: str = ""
    expression: str = ""          # new: expression language
    paranoia: int = 1
    tags: list[str] = field(default_factory=list)
    ruleset: str = "core"         # core | wordpress | laravel | api | virtual | ...
    enabled: bool = True
    _rx: SafeRegex | None = field(default=None, repr=False)

    def compile(self, timeout_ms: int = 50) -> None:
        if self.pattern:
            self._rx = SafeRegex(self.pattern, timeout_ms=timeout_ms)

    def match_value(self, value: str) -> bool:
        if not self.pattern:
            return False
        if not self._rx:
            self.compile()
        return bool(self._rx and self._rx.search(value))

    def match_expression(self, ctx: dict[str, Any], timeout_ms: int = 50) -> bool:
        if not self.expression:
            return False
        return evaluate_expression(self.expression, ctx, timeout_ms=timeout_ms).matched


@dataclass
class Exclusion:
    rule_id: str
    paths: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)


@dataclass
class Match:
    rule_id: str
    msg: str
    severity: str
    score: int
    phase: str
    target: str
    tags: list[str]
    ruleset: str = "core"


@dataclass
class Decision:
    anomaly_score: int = 0
    matches: list[Match] = field(default_factory=list)
    max_severity: str = "NONE"
    verdict: str = "ALLOW"
    reason: str = "clean"
    excluded: list[str] = field(default_factory=list)

    def add(self, m: Match) -> None:
        self.matches.append(m)
        self.anomaly_score += m.score
        order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        if order.get(m.severity, 0) > order.get(self.max_severity, 0):
            self.max_severity = m.severity


class RuleEngine:
    def __init__(self) -> None:
        self.rules: list[Rule] = []
        self.by_phase: dict[str, list[Rule]] = {}
        self.exclusions: list[Exclusion] = []
        self.version: str = "0"
        self.enabled_rulesets: set[str] = {"core"}
        self._timeout_ms: int = 50

    def load(
        self,
        config_dir: str,
        paranoia: int,
        timeout_ms: int = 50,
        enabled_rulesets: list[str] | None = None,
    ) -> None:
        self._timeout_ms = timeout_ms
        self.enabled_rulesets = set(enabled_rulesets or ["core"])
        self.enabled_rulesets.add("core")
        self.enabled_rulesets.add("virtual")  # virtual patches always available

        root = Path(config_dir)
        self.rules.clear()

        # 1. Core rules
        rules_dir = root / "rules"
        if rules_dir.is_dir():
            for f in sorted(rules_dir.glob("*.yaml")):
                self._load_rules_file(f, paranoia, timeout_ms, ruleset="core")

        # 2. Managed rulesets (wordpress, laravel, api, ...)
        rulesets_dir = root / "rulesets"
        if rulesets_dir.is_dir():
            for rs_dir in sorted(rulesets_dir.iterdir()):
                if not rs_dir.is_dir():
                    continue
                rs_name = rs_dir.name.lower()
                if rs_name not in self.enabled_rulesets:
                    continue
                for f in sorted(rs_dir.glob("*.yaml")):
                    self._load_rules_file(f, paranoia, timeout_ms, ruleset=rs_name)

        # 3. Virtual patches (hot-loadable CVE patches)
        vp_dir = root / "virtual_patches"
        if vp_dir.is_dir():
            for f in sorted(vp_dir.glob("*.yaml")):
                self._load_rules_file(f, paranoia, timeout_ms, ruleset="virtual")

        # Exclusions
        self.exclusions.clear()
        excl_dir = root / "exclusions"
        if excl_dir.is_dir():
            for f in sorted(excl_dir.glob("*.yaml")):
                self._load_exclusions(f)

        self.by_phase = {}
        for r in self.rules:
            if r.enabled:
                self.by_phase.setdefault(r.phase, []).append(r)

        self.version = f"{len(self.rules)}r-p{paranoia}-rs{len(self.enabled_rulesets)}"
        log.info(
            "Engine ready: %d rules, %d exclusions, rulesets=%s, version=%s",
            len(self.rules), len(self.exclusions), sorted(self.enabled_rulesets), self.version,
        )

    def _load_rules_file(self, path: Path, paranoia: int, timeout_ms: int, ruleset: str = "core") -> None:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for raw in data.get("rules") or []:
            try:
                pr = int(raw.get("paranoia", 1))
                if pr > paranoia:
                    continue
                pattern = str(raw.get("pattern") or "")
                expression = str(raw.get("expression") or "")
                if not pattern and not expression:
                    continue
                r = Rule(
                    id=str(raw["id"]),
                    msg=raw.get("msg", raw["id"]),
                    severity=str(raw.get("severity", "MEDIUM")).upper(),
                    score=int(raw.get("score", 3)),
                    phase=str(raw.get("phase", "request_uri")),
                    targets=list(raw.get("targets") or ["uri", "body"]),
                    pattern=pattern,
                    expression=expression,
                    paranoia=pr,
                    tags=list(raw.get("tags") or []),
                    ruleset=ruleset,
                    enabled=bool(raw.get("enabled", True)),
                )
                r.compile(timeout_ms)
                self.rules.append(r)
            except Exception as exc:
                log.warning("Skip rule %s in %s: %s", raw.get("id"), path.name, exc)

    def _load_exclusions(self, path: Path) -> None:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for raw in data.get("exclusions") or []:
            self.exclusions.append(Exclusion(
                rule_id=str(raw["rule_id"]),
                paths=list(raw.get("paths") or []),
                params=list(raw.get("params") or []),
            ))

    def _is_excluded(self, rule_id: str, path: str, param_names: set[str]) -> bool:
        for ex in self.exclusions:
            if ex.rule_id not in (rule_id, "*"):
                continue
            path_ok = not ex.paths or any(path.startswith(p) or p in path for p in ex.paths)
            param_ok = not ex.params or any(p in param_names for p in ex.params)
            if path_ok and param_ok:
                return True
        return False

    @staticmethod
    def _ssrf_internal_hosts(text: str) -> list[str]:
        """Detect URL authorities pointing at non-global destinations.

        This is a request-side heuristic. Outbound fetchers must independently
        validate DNS answers and every redirect to prevent DNS rebinding.
        """
        found: list[str] = []
        url_re = re.compile(r"(?i)(?:(?:https?|ftp):)?//[^\s\"'<>]+")

        def legacy_ipv4(host: str):
            parts = host.split(".")
            if not 1 <= len(parts) <= 4:
                return None
            nums = []
            for part in parts:
                try:
                    if part.lower().startswith("0x"):
                        n = int(part[2:], 16)
                    elif len(part) > 1 and part.startswith("0"):
                        n = int(part[1:] or "0", 8)
                    elif part.isdigit():
                        n = int(part, 10)
                    else:
                        return None
                except ValueError:
                    return None
                nums.append(n)
            if len(nums) == 1:
                if nums[0] > 0xffffffff:
                    return None
                value = nums[0]
            else:
                if any(n > 255 for n in nums[:-1]):
                    return None
                bits = 8 * (5 - len(nums))
                if nums[-1] >= (1 << bits):
                    return None
                value = nums[-1]
                for i, n in enumerate(nums[:-1]):
                    value |= n << (24 - 8 * i)
            return ipaddress.IPv4Address(value)

        for raw in url_re.findall(text or ""):
            try:
                host = (urlsplit(raw).hostname or "").rstrip(".").lower()
            except Exception:
                continue
            if not host:
                continue
            blocked = host in {"localhost", "metadata", "instance-data", "metadata.google.internal"} or host.endswith((".localhost", ".local", ".internal"))
            try:
                try:
                    addr = ipaddress.ip_address(host)
                except ValueError:
                    addr = legacy_ipv4(host)
                if addr is not None and not addr.is_global:
                    blocked = True
            except (ValueError, TypeError, OverflowError):
                pass
            if blocked:
                found.append(host)
        return found

    def evaluate(
        self,
        method: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body_text: str,
        param_names: set[str],
        anomaly_threshold: int,
        critical_score: int,
        allowed_rulesets: set[str] | None = None,
        paranoia_level: int | None = None,
    ) -> Decision:
        d = Decision()
        ua = ""
        headers_l = {k.lower(): v for k, v in headers.items()}
        for k, v in headers_l.items():
            if k == "user-agent":
                ua = v
                break

        norm_path = normalize_path(path)
        norm_query = normalize(query)
        norm_uri = normalize(f"{path}?{query}" if query else path)
        norm_body = normalize(body_text)
        norm_ua = normalize(ua, deep=False)
        header_blob = normalize("\n".join(f"{k}: {v}" for k, v in headers.items()), deep=False)
        hdr_values = "\n".join(
            v for k, v in headers.items()
            if k.lower() not in _SKIP_HEADER_VALUES and not k.lower().startswith("sec-")
        )
        norm_hdrvals = normalize(hdr_values) if hdr_values else ""
        raw_text = f"{path}?{query}\n{body_text}" if query else f"{path}\n{body_text}"
        if hdr_values:
            raw_text += "\n" + hdr_values
        try:
            rawdec_text = unquote(raw_text)
        except Exception:
            rawdec_text = raw_text
        # Undecoded path/query/headers (+ body only when it is textual): the only place a stripped
        # NUL byte is still visible, since normalize() removes it before signature matching.
        ct_l = headers_l.get("content-type", "").split(";")[0].strip().lower()
        textual_body = ct_l in ("", "application/x-www-form-urlencoded", "application/json", "text/plain",
                                "application/xml", "text/xml", "application/soap+xml", "multipart/form-data")
        rawargs_text = f"{path}?{query}" if query else path
        if hdr_values:
            rawargs_text += "\n" + hdr_values
        if textual_body and body_text:
            rawargs_text += "\n" + body_text
        try:
            rawargsdec_text = unquote(rawargs_text)
        except Exception:
            rawargsdec_text = rawargs_text
        try:
            b64_decoded = _b64_candidates(raw_text)
        except Exception:
            b64_decoded = []
        if b64_decoded:
            rawdec_text = rawdec_text + "\n" + "\n".join(b64_decoded)

        targets_map = {
            "method": method,
            "path": norm_path,
            "query": norm_query,
            "uri": norm_uri,
            "body": norm_body,
            "ua": norm_ua,
            "headers": header_blob,
            "hdrvals": norm_hdrvals,
            "raw": raw_text,
            "rawdec": rawdec_text,
            "rawargs": rawargs_text,
            "rawargsdec": rawargsdec_text,
        }

        # Context for expression language
        ctx = {
            **targets_map,
            "headers_dict": headers_l,
            "param_names": param_names,
        }

        # Semantic SSRF check: catches non-canonical numeric IP literals that
        # signature-only rules cannot reliably enumerate.
        ssrf_hosts = self._ssrf_internal_hosts(norm_query + "\n" + norm_body + "\n" + norm_uri)
        if ssrf_hosts:
            d.add(Match(
                rule_id="SSRF-INTERNAL-HOST",
                msg="SSRF — URL points to a local/private destination",
                severity="CRITICAL",
                score=10,
                phase="request_uri",
                target="url-host",
                tags=["ssrf", "internal-network"],
                ruleset="core",
            ))

        for phase in ("request_headers", "request_uri", "request_body"):
            for rule in self.by_phase.get(phase, []):
                if allowed_rulesets is not None and rule.ruleset not in allowed_rulesets and rule.ruleset != "virtual":
                    continue
                if paranoia_level is not None and rule.paranoia > paranoia_level:
                    continue
                if self._is_excluded(rule.id, path, param_names):
                    d.excluded.append(rule.id)
                    continue

                matched = False
                matched_target = ""

                # Expression takes priority if present
                if rule.expression:
                    if rule.match_expression(ctx, self._timeout_ms):
                        matched = True
                        matched_target = "expression"
                else:
                    tnames = list(rule.targets)
                    if "hdrvals" not in tnames and _ARG_TARGETS.intersection(tnames):
                        tnames.append("hdrvals")
                    for tname in tnames:
                        value = targets_map.get(tname, "")
                        if not value:
                            continue
                        try:
                            if rule.match_value(value):
                                matched = True
                                matched_target = tname
                                break
                        except Exception:
                            continue

                if matched:
                    d.add(Match(
                        rule_id=rule.id,
                        msg=rule.msg,
                        severity=rule.severity,
                        score=rule.score,
                        phase=phase,
                        target=matched_target,
                        tags=rule.tags,
                        ruleset=rule.ruleset,
                    ))

        if d.max_severity == "CRITICAL" or d.anomaly_score >= critical_score:
            d.verdict = "BLOCK"
            d.reason = "critical-or-high-anomaly"
        elif d.anomaly_score >= anomaly_threshold:
            d.verdict = "BLOCK"
            d.reason = "anomaly-threshold"
        elif d.matches:
            d.verdict = "LOG"
            d.reason = "rule-match"
        else:
            d.verdict = "ALLOW"
            d.reason = "clean"
        return d

    def list_rulesets(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for r in self.rules:
            counts[r.ruleset] = counts.get(r.ruleset, 0) + 1
        return counts

    def reload_virtual_patches(self, config_dir: str, paranoia: int) -> int:
        """Hot-reload only virtual patches without full engine reload."""
        vp_dir = Path(config_dir) / "virtual_patches"
        # Remove old virtual rules
        self.rules = [r for r in self.rules if r.ruleset != "virtual"]
        before = len(self.rules)
        if vp_dir.is_dir():
            for f in sorted(vp_dir.glob("*.yaml")):
                self._load_rules_file(f, paranoia, self._timeout_ms, ruleset="virtual")
        # Rebuild phase index
        self.by_phase = {}
        for r in self.rules:
            if r.enabled:
                self.by_phase.setdefault(r.phase, []).append(r)
        added = len(self.rules) - before
        self.version = f"{len(self.rules)}r-vp"
        log.info("Virtual patches reloaded: +%d rules", added)
        return added


_engine: RuleEngine | None = None


def get_engine() -> RuleEngine:
    if _engine is None:
        raise RuntimeError("engine not initialized")
    return _engine


def init_engine(
    config_dir: str,
    paranoia: int,
    timeout_ms: int = 50,
    enabled_rulesets: list[str] | None = None,
) -> RuleEngine:
    global _engine
    eng = RuleEngine()
    eng.load(config_dir, paranoia, timeout_ms, enabled_rulesets=enabled_rulesets)
    _engine = eng
    return eng
