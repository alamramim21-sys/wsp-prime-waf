"""File upload inspection — extension, MIME, magic bytes, size."""
from __future__ import annotations

from dataclasses import dataclass

from ..parsers.body import UploadedFile


@dataclass
class UploadFinding:
    filename: str
    reason: str
    severity: str


# Magic byte signatures (prefix)
MAGIC = {
    b"MZ": "windows-executable",
    b"\x7fELF": "elf-executable",
    b"#!": "script-shebang",
    b"<?php": "php-source",
    b"<%": "asp-jsp-source",
    b"\xca\xfe\xba\xbe": "java-class",
    b"PK\x03\x04": "zip-container",  # also jar/apk/docx — flag for secondary check
}


def inspect_uploads(
    files: list[UploadedFile],
    blocked_extensions: list[str],
    max_bytes: int,
) -> list[UploadFinding]:
    findings: list[UploadFinding] = []
    blocked_ext = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in blocked_extensions}

    for f in files:
        name = f.filename or "unknown"
        lower = name.lower()

        if len(f.data) > max_bytes:
            findings.append(UploadFinding(name, "upload-too-large", "HIGH"))
            continue

        for ext in blocked_ext:
            if lower.endswith(ext):
                findings.append(UploadFinding(name, f"blocked-extension:{ext}", "CRITICAL"))
                break

        # double extension e.g. shell.php.jpg
        parts = lower.split(".")
        if len(parts) >= 3:
            for p in parts[1:-1]:
                if f".{p}" in blocked_ext:
                    findings.append(UploadFinding(name, f"double-ext:{p}", "HIGH"))
                    break

        data = f.data[:64]
        for magic, label in MAGIC.items():
            if data.startswith(magic):
                # zip containers often legitimate (docx/xlsx); only flag if ext is executable-like
                if label == "zip-container" and not any(lower.endswith(e) for e in (".jar", ".war", ".apk", ".zip")):
                    continue
                findings.append(UploadFinding(name, f"magic:{label}", "CRITICAL" if "exec" in label or "php" in label or "script" in label else "HIGH"))
                break

        # content-type vs extension mismatch mild signal
        if f.content_type.startswith("image/") and any(lower.endswith(e) for e in blocked_ext):
            findings.append(UploadFinding(name, "mime-ext-mismatch", "HIGH"))

    return findings
