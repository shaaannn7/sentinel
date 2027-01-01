"""Attachment extraction with security checks."""

import hashlib
import io
import os
import re
import time
import zipfile
import zlib
from email.message import Message

from app.services.email_parser.body import (
    detect_html_credential_form_cues,
    detect_html_smuggling_cues,
)
from app.services.email_parser.models import Attachment


# Magic byte signatures
_MAGIC = {
    b"\x4d\x5a": "PE",
    b"\x7f\x45\x4c\x46": "ELF",
    b"PK\x03\x04": "ZIP",
    b"PK\x05\x06": "ZIP_EMPTY",
    b"\x1f\x8b": "GZIP",
    b"%PDF": "PDF",
    b"\x89PNG\r\n\x1a\n": "PNG",
    b"GIF87a": "GIF87",
    b"GIF89a": "GIF89",
    b"\xff\xd8\xff": "JPEG",
    b"<?xml": "XML",
    b"<html": "HTML",
    b"#!/": "SCRIPT",
    b"<svg": "SVG",
}


# Suspicious extensions / magic combos
_SUSPICIOUS_EXT = {
    "exe", "bat", "cmd", "com", "cpl", "dll", "msi", "msp", "scr", "vbs", "js",
    "jse", "wsf", "wsh", "ps1", "psm1", "jar", "hta", "lnk", "reg",
    "html", "htm", "svg", "iso", "img", "vhd",
}


def _safe_filename(name: str) -> str:
    """Strip path components and shell metacharacters."""
    if not name:
        return "attachment"
    base = os.path.basename(name)
    clean = re.sub(r"[^a-zA-Z0-9.\-_]", "_", base)
    if not clean or clean.startswith("."):
        clean = "attachment"
    return clean[:200]


def _detect_magic(data: bytes) -> str | None:
    """Detect file type from first bytes."""
    for sig, name in _MAGIC.items():
        if data.startswith(sig):
            return name
    return None


def _extension(name: str) -> str:
    """Return lowercased extension without dot."""
    _, ext = os.path.splitext(name)
    return ext.lstrip(".").lower()


def _inspect_archive_safety(
    payload: bytes,
    magic: str | None,
    ext: str,
    max_bytes: int,
    max_ratio: float,
    max_entries: int = 1000,
) -> None:
    """Inspect archive headers/metadata in memory without executing or writing files."""
    if not payload:
        return
    compressed_len = max(len(payload), 1)
    if magic == "ZIP" or ext == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as zf:
                infos = zf.infolist()
                if len(infos) > max_entries:
                    raise ValueError(
                        f"ZIP attachment exceeds maximum archive entry limit of {max_entries}"
                    )
                total_uncompressed = sum(max(0, info.file_size) for info in infos)
                if total_uncompressed > max_bytes or (total_uncompressed / compressed_len) > max_ratio:
                    raise ValueError(
                        "ZIP attachment exceeds decompression safety limits (potential zip bomb)"
                    )
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError):
            return
    elif magic == "GZIP" or ext in {"gz", "gzip"}:
        limit = int(min(max_bytes, compressed_len * max_ratio))
        if limit < 0:
            limit = 0
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = decomp.decompress(payload, limit + 1)
            if len(out) > limit or (len(out) > max_bytes) or (decomp.unconsumed_tail and len(out) >= limit):
                raise ValueError(
                    "GZIP attachment exceeds decompression safety limits (potential gzip bomb)"
                )
        except zlib.error:
            return


def extract_attachments(
    msg: Message,
    max_attachments: int = 50,
    max_payload_bytes: int = 25 * 1024 * 1024,
    max_decompression_bytes: int = 25 * 1024 * 1024,
    max_decompression_ratio: float = 100.0,
    deadline: float | None = None,
) -> list[Attachment]:
    """Walk the message and extract attachment metadata safely with bounds.

    Attachments are NEVER executed. We only compute metadata (size, hash, magic).
    """
    out: list[Attachment] = []
    part_count = 0
    stack: list[Message] = [msg]
    while stack:
        if deadline is not None and time.monotonic() > deadline:
            raise ValueError("Email attachment parsing exceeded time limit")
        part = stack.pop(0)
        part_count += 1
        if part_count > 1000 or len(out) >= max_attachments:
            break
        # Do not descend into attached message/rfc822 subtrees; parse_email analyzes them separately.
        if part is not msg and part.get_content_type().lower() == "message/rfc822":
            continue
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                children = [child for child in payload if isinstance(child, Message)]
                stack = children + stack
            continue
        disposition = (part.get("Content-Disposition") or "").lower()
        try:
            filename = part.get_filename()
        except Exception:
            filename = None
        # Treat as attachment if disposition says so, filename is non-text, or filename is active markup (.html/.htm/.svg)
        fname_ext = _extension(filename) if filename else ""
        if (
            "attachment" in disposition
            or (filename and part.get_content_maintype() != "text")
            or (filename and fname_ext in {"html", "htm", "svg"})
        ):
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:
                payload = b""
            if not isinstance(payload, (bytes, bytearray)):
                payload = str(payload).encode("utf-8", errors="replace")
            payload = bytes(payload)

            if len(payload) > max_payload_bytes:
                # Truncate payload for hashing to avoid memory exhaustion
                payload = payload[:max_payload_bytes]

            if not filename:
                filename = "part.bin"
            safe_name = _safe_filename(filename)
            ext = _extension(safe_name)
            sha256 = hashlib.sha256(payload).hexdigest()
            magic = _detect_magic(payload[:16]) if payload else None
            _inspect_archive_safety(
                payload,
                magic,
                ext,
                max_bytes=max_decompression_bytes,
                max_ratio=max_decompression_ratio,
            )
            suspicious = ext in _SUSPICIOUS_EXT or magic in {"PE", "ELF", "DOS", "SCRIPT", "SVG", "HTML"}
            smuggling_cues: list[str] = []
            form_cues: list[str] = []
            if ext in {"html", "htm", "svg"} or magic in {"HTML", "SVG"} or part.get_content_type().lower() in {"text/html", "image/svg+xml"}:
                decoded_head = payload[:262144].decode("utf-8", errors="ignore")
                smuggling_cues = detect_html_smuggling_cues(decoded_head)
                form_cues = detect_html_credential_form_cues(decoded_head)
                if smuggling_cues or form_cues:
                    suspicious = True

            out.append(Attachment(
                filename=safe_name,
                mime_type=part.get_content_type() or "application/octet-stream",
                size=len(payload),
                sha256=sha256,
                extension=ext or None,
                is_suspicious=suspicious,
                magic_bytes=magic,
                smuggling_indicators=smuggling_cues,
                form_indicators=form_cues,
            ))
    return out
