"""Native JA3 / JA4 from TLS ClientHello bytes + edge-header helpers.

JA3 = MD5(SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)
  https://github.com/salesforce/ja3

JA4 (TCP) ≈ FoxIO-style:
  <proto><version><sni><cipher_count><ext_count><alpn>_<cipher_hash>_<ext_hash>
  https://github.com/FoxIO-LLC/ja4

Sources (priority):
  1. Raw ClientHello bytes (native) — X-Client-Hello / X-TLS-Client-Hello (base64)
     or application-injected bytes from a TLS front
  2. Edge headers X-JA3 / X-JA3-Hash / X-JA4 (only when trusted proxy)
"""
from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Optional


# GREASE values (RFC 8701)
_GREASE = {int(f"0x{n:01x}a{n:01x}a", 16) for n in range(16)}


@dataclass
class JA3Result:
    ja3_string: str = ""
    ja3_hash: str = ""
    tls_version: int = 0
    cipher_count: int = 0
    extension_count: int = 0


@dataclass
class JA4Result:
    ja4: str = ""
    ja4_r: str = ""  # raw (unsorted) variant if computed
    tls_version: str = ""
    sni: str = ""
    alpn: str = ""
    cipher_count: int = 0
    extension_count: int = 0


@dataclass
class TLSFingerprint:
    """Combined native TLS fingerprint."""
    ja3: JA3Result = field(default_factory=JA3Result)
    ja4: JA4Result = field(default_factory=JA4Result)
    source: str = ""  # native | header | none
    ok: bool = False


def _is_grease(v: int) -> bool:
    return v in _GREASE or ((v & 0x0f0f) == 0x0a0a and (v & 0xf0f0) in {
        0x0000, 0x1010, 0x2020, 0x3030, 0x4040, 0x5050, 0x6060, 0x7070,
        0x8080, 0x9090, 0xa0a0, 0xb0b0, 0xc0c0, 0xd0d0, 0xe0e0, 0xf0f0,
    })


def _tls_version_label(code: int) -> str:
    # Map wire version / supported_versions to JA4 label
    mapping = {
        0x0304: "13",  # TLS 1.3
        0x0303: "12",
        0x0302: "11",
        0x0301: "10",
        0x0300: "s3",
        0x0002: "s2",
    }
    return mapping.get(code, f"{code:04x}"[-2:] if code else "00")


def _parse_client_hello_fields(data: bytes) -> Optional[dict]:
    """Low-level ClientHello field extraction. Returns dict or None."""
    try:
        # Accept full TLS record (0x16...) or bare handshake starting with 0x01
        if len(data) < 38:
            return None
        if data[0] == 0x16:
            hs = data[5:]
        elif data[0] == 0x01:
            hs = data
        else:
            # Maybe multiple records — find handshake
            hs = None
            off = 0
            while off + 5 <= len(data):
                if data[off] == 0x16:
                    rec_len = struct.unpack("!H", data[off + 3:off + 5])[0]
                    chunk = data[off + 5:off + 5 + rec_len]
                    if chunk and chunk[0] == 0x01:
                        hs = chunk
                        break
                    off += 5 + rec_len
                else:
                    off += 1
            if hs is None:
                return None

        if not hs or hs[0] != 0x01:
            return None
        if len(hs) < 4:
            return None
        body = hs[4:]
        if len(body) < 34:
            return None

        version = struct.unpack("!H", body[0:2])[0]
        sid_len = body[34]
        offset = 35 + sid_len
        if len(body) < offset + 2:
            return None
        cs_len = struct.unpack("!H", body[offset:offset + 2])[0]
        offset += 2
        ciphers: list[int] = []
        for i in range(0, cs_len, 2):
            if offset + i + 2 > len(body):
                break
            ciphers.append(struct.unpack("!H", body[offset + i:offset + i + 2])[0])
        offset += cs_len
        if len(body) < offset + 1:
            return None
        comp_len = body[offset]
        offset += 1 + comp_len

        extensions: list[int] = []
        curves: list[int] = []
        formats: list[int] = []
        alpn_list: list[str] = []
        has_sni = False
        supported_versions: list[int] = []
        sig_algs: list[int] = []

        if len(body) >= offset + 2:
            ext_total = struct.unpack("!H", body[offset:offset + 2])[0]
            offset += 2
            end = min(offset + ext_total, len(body))
            while offset + 4 <= end:
                etype = struct.unpack("!H", body[offset:offset + 2])[0]
                elen = struct.unpack("!H", body[offset + 2:offset + 4])[0]
                offset += 4
                if offset + elen > len(body):
                    break
                edata = body[offset:offset + elen]
                offset += elen
                extensions.append(etype)

                # server_name (0)
                if etype == 0 and len(edata) >= 5:
                    has_sni = True
                # supported_groups / elliptic_curves (10)
                if etype == 10 and len(edata) >= 2:
                    glen = struct.unpack("!H", edata[0:2])[0]
                    for i in range(2, 2 + glen, 2):
                        if i + 2 <= len(edata):
                            curves.append(struct.unpack("!H", edata[i:i + 2])[0])
                # ec_point_formats (11)
                if etype == 11 and len(edata) >= 1:
                    flen = edata[0]
                    for i in range(1, 1 + flen):
                        if i < len(edata):
                            formats.append(edata[i])
                # ALPN (16)
                if etype == 16 and len(edata) >= 2:
                    pos = 2
                    while pos < len(edata):
                        l = edata[pos]
                        pos += 1
                        if pos + l <= len(edata):
                            try:
                                alpn_list.append(edata[pos:pos + l].decode("ascii", errors="ignore"))
                            except Exception:
                                pass
                            pos += l
                        else:
                            break
                # supported_versions (43)
                if etype == 43 and len(edata) >= 1:
                    vlen = edata[0]
                    for i in range(1, 1 + vlen, 2):
                        if i + 2 <= len(edata):
                            supported_versions.append(struct.unpack("!H", edata[i:i + 2])[0])
                # signature_algorithms (13)
                if etype == 13 and len(edata) >= 2:
                    slen = struct.unpack("!H", edata[0:2])[0]
                    for i in range(2, 2 + slen, 2):
                        if i + 2 <= len(edata):
                            sig_algs.append(struct.unpack("!H", edata[i:i + 2])[0])

        return {
            "version": version,
            "ciphers": ciphers,
            "extensions": extensions,
            "curves": curves,
            "formats": formats,
            "alpn": alpn_list,
            "has_sni": has_sni,
            "supported_versions": supported_versions,
            "sig_algs": sig_algs,
        }
    except Exception:
        return None


def _ja3_from_fields(f: dict) -> JA3Result:
    version = f["version"]
    ciphers = [str(c) for c in f["ciphers"]]
    extensions = [str(e) for e in f["extensions"]]
    curves = [str(c) for c in f["curves"]]
    formats = [str(x) for x in f["formats"]]
    ja3 = ",".join([
        str(version),
        "-".join(ciphers),
        "-".join(extensions),
        "-".join(curves),
        "-".join(formats),
    ])
    return JA3Result(
        ja3_string=ja3,
        ja3_hash=hashlib.md5(ja3.encode()).hexdigest(),
        tls_version=version,
        cipher_count=len(ciphers),
        extension_count=len(extensions),
    )


def _ja4_from_fields(f: dict) -> JA4Result:
    """FoxIO-inspired JA4_a / JA4 fingerprint for TCP TLS."""
    # Effective version: highest non-GREASE supported_version, else hello version
    ver_code = f["version"]
    for sv in f.get("supported_versions") or []:
        if not _is_grease(sv) and sv > ver_code:
            ver_code = sv
    ver = _tls_version_label(ver_code)

    ciphers_ng = [c for c in f["ciphers"] if not _is_grease(c)]
    exts_ng = [e for e in f["extensions"] if not _is_grease(e)]

    sni = "d" if f.get("has_sni") else "i"
    cipher_count = min(len(ciphers_ng), 99)
    ext_count = min(len(exts_ng), 99)

    # ALPN first+last alnum of first protocol, else 00
    alpn = "00"
    if f.get("alpn"):
        p = f["alpn"][0] or ""
        chars = [c for c in p if c.isalnum()]
        if len(chars) >= 2:
            alpn = (chars[0] + chars[-1]).lower()
        elif len(chars) == 1:
            alpn = (chars[0] + chars[0]).lower()

    # Cipher hash: sorted cipher hex list, sha256 → 12 hex
    cipher_hex = ",".join(f"{c:04x}" for c in sorted(ciphers_ng))
    cipher_hash = hashlib.sha256(cipher_hex.encode()).hexdigest()[:12]

    # Extension hash: sorted extensions excluding SNI(0) and ALPN(16), plus sig algs
    ext_for_hash = sorted(e for e in exts_ng if e not in (0, 16))
    ext_parts = [f"{e:04x}" for e in ext_for_hash]
    sig_ng = [s for s in (f.get("sig_algs") or []) if not _is_grease(s)]
    if sig_ng:
        ext_parts.append("_".join(f"{s:04x}" for s in sorted(sig_ng)))
    ext_hash = hashlib.sha256(",".join(ext_parts).encode()).hexdigest()[:12]

    proto = "t"  # TCP
    ja4 = f"{proto}{ver}{sni}{cipher_count:02d}{ext_count:02d}{alpn}_{cipher_hash}_{ext_hash}"

    # Raw (unsorted cipher order) variant — useful for some analytics
    cipher_hex_r = ",".join(f"{c:04x}" for c in ciphers_ng)
    cipher_hash_r = hashlib.sha256(cipher_hex_r.encode()).hexdigest()[:12]
    ja4_r = f"{proto}{ver}{sni}{cipher_count:02d}{ext_count:02d}{alpn}_{cipher_hash_r}_{ext_hash}"

    return JA4Result(
        ja4=ja4,
        ja4_r=ja4_r,
        tls_version=ver,
        sni=sni,
        alpn=alpn,
        cipher_count=cipher_count,
        extension_count=ext_count,
    )


def ja3_from_client_hello(data: bytes) -> Optional[JA3Result]:
    f = _parse_client_hello_fields(data)
    if not f:
        return None
    return _ja3_from_fields(f)


def ja4_from_client_hello(data: bytes) -> Optional[JA4Result]:
    f = _parse_client_hello_fields(data)
    if not f:
        return None
    return _ja4_from_fields(f)


def fingerprint_from_client_hello(data: bytes) -> TLSFingerprint:
    """Native JA3 + JA4 from ClientHello bytes."""
    f = _parse_client_hello_fields(data)
    if not f:
        return TLSFingerprint(source="none", ok=False)
    return TLSFingerprint(
        ja3=_ja3_from_fields(f),
        ja4=_ja4_from_fields(f),
        source="native",
        ok=True,
    )


def fingerprint_from_b64_client_hello(b64: str) -> TLSFingerprint:
    """Decode base64 ClientHello (edge / front inject) and fingerprint."""
    if not b64 or not b64.strip():
        return TLSFingerprint(source="none", ok=False)
    try:
        raw = base64.b64decode(b64.strip())
    except Exception:
        try:
            raw = base64.urlsafe_b64decode(b64.strip() + "==")
        except Exception:
            return TLSFingerprint(source="none", ok=False)
    fp = fingerprint_from_client_hello(raw)
    if fp.ok:
        fp.source = "native-b64"
    return fp


def ja3_from_header_value(value: str) -> JA3Result:
    """Accept either full JA3 string or MD5 hash from edge proxy."""
    v = (value or "").strip()
    if not v:
        return JA3Result()
    if "," in v:
        return JA3Result(ja3_string=v, ja3_hash=hashlib.md5(v.encode()).hexdigest())
    return JA3Result(ja3_hash=v)


def extract_client_hello_from_headers(headers: dict[str, str]) -> Optional[bytes]:
    """Pull base64 ClientHello from known inject headers."""
    h = {k.lower(): v for k, v in headers.items()}
    for key in (
        "x-client-hello",
        "x-tls-client-hello",
        "x-ja3-raw",
        "x-tls-clienthello",
    ):
        val = h.get(key) or ""
        if not val:
            continue
        try:
            return base64.b64decode(val.strip())
        except Exception:
            try:
                return base64.urlsafe_b64decode(val.strip() + "==")
            except Exception:
                continue
    return None
