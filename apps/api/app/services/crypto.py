"""AEAD AES-256-GCM envelope encryption, key rotation, and credential masking for mail connectors."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import settings

_KEY_BYTES_LEN = 32
_NONCE_BYTES_LEN = 12


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padded = text + ("=" * ((4 - len(text) % 4) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def parse_master_key(raw_key: str) -> bytes:
    """Decode and validate a 32-byte master key (base64url/base64 or 64-char hex)."""
    cleaned = raw_key.strip()
    if not cleaned:
        raise ValueError("CREDENTIALS_MASTER_KEY is empty")
    if len(cleaned) == 64:
        try:
            key = bytes.fromhex(cleaned)
            if len(key) == _KEY_BYTES_LEN:
                return key
        except ValueError:
            pass
    try:
        key = _b64u_decode(cleaned)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("CREDENTIALS_MASTER_KEY must decode to 32 bytes (base64url or hex)") from exc
    if len(key) != _KEY_BYTES_LEN:
        raise ValueError("CREDENTIALS_MASTER_KEY must be exactly 32 bytes (256 bits)")
    return key


def master_key_fingerprint(key_bytes: bytes) -> str:
    """Return a short non-secret identifier for a KEK version."""
    return hashlib.sha256(key_bytes).hexdigest()[:16]


def _get_primary_kek() -> bytes:
    raw = settings.CREDENTIALS_MASTER_KEY.strip()
    if not raw:
        raise RuntimeError(
            "CREDENTIALS_MASTER_KEY must be configured before encrypting or decrypting connector credentials"
        )
    return parse_master_key(raw)


def _get_candidate_keks() -> list[bytes]:
    keks = [_get_primary_kek()]
    prev = settings.CREDENTIALS_MASTER_KEY_PREVIOUS.strip()
    if prev:
        parsed_prev = parse_master_key(prev)
        if parsed_prev != keks[0]:
            keks.append(parsed_prev)
    return keks


def generate_dek() -> bytes:
    """Return a fresh CSPRNG 256-bit data encryption key."""
    return os.urandom(_KEY_BYTES_LEN)


def wrap_dek(dek: bytes, *, tenant_id: str, key_id: str, kek: bytes | None = None) -> tuple[str, str]:
    """Wrap a tenant DEK under the master KEK using AES-256-GCM; return (wrapped_json, kek_version)."""
    if len(dek) != _KEY_BYTES_LEN:
        raise ValueError("DEK must be 32 bytes")
    chosen_kek = kek if kek is not None else _get_primary_kek()
    nonce = os.urandom(_NONCE_BYTES_LEN)
    aad = f"sentinel:dek:v1:{tenant_id}:{key_id}".encode("utf-8")
    ct = AESGCM(chosen_kek).encrypt(nonce, dek, aad)
    envelope = json.dumps(
        {
            "v": 1,
            "alg": "A256GCM",
            "nonce": _b64u_encode(nonce),
            "ct": _b64u_encode(ct),
        },
        separators=(",", ":"),
    )
    return envelope, master_key_fingerprint(chosen_kek)


def unwrap_dek(wrapped_json: str, *, tenant_id: str, key_id: str) -> bytes:
    """Unwrap a tenant DEK trying current and optional previous KEK."""
    payload = json.loads(wrapped_json)
    if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("alg") != "A256GCM":
        raise ValueError("Unsupported wrapped DEK envelope format")
    nonce = _b64u_decode(str(payload["nonce"]))
    ct = _b64u_decode(str(payload["ct"]))
    aad = f"sentinel:dek:v1:{tenant_id}:{key_id}".encode("utf-8")
    for kek in _get_candidate_keks():
        try:
            return AESGCM(kek).decrypt(nonce, ct, aad)
        except InvalidTag:
            continue
    raise ValueError("Unable to unwrap tenant encryption key with configured master key(s)")


def encrypt_credentials_payload(
    credentials: dict[str, Any],
    *,
    dek: bytes,
    tenant_id: str,
    connector_id: str,
    key_id: str,
) -> str:
    """Encrypt a JSON credentials mapping under a tenant DEK bound to tenant+connector AAD."""
    nonce = os.urandom(_NONCE_BYTES_LEN)
    plaintext = json.dumps(credentials, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aad = f"sentinel:cred:v1:{tenant_id}:{connector_id}".encode("utf-8")
    ct = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return json.dumps(
        {
            "v": 1,
            "alg": "A256GCM",
            "key_id": key_id,
            "nonce": _b64u_encode(nonce),
            "ct": _b64u_encode(ct),
        },
        separators=(",", ":"),
    )


def decrypt_credentials_payload(
    encrypted_json: str,
    *,
    dek: bytes,
    tenant_id: str,
    connector_id: str,
) -> dict[str, Any]:
    """Decrypt connector credentials JSON and verify AAD binding."""
    payload = json.loads(encrypted_json)
    if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("alg") != "A256GCM":
        raise ValueError("Unsupported credentials envelope format")
    nonce = _b64u_decode(str(payload["nonce"]))
    ct = _b64u_decode(str(payload["ct"]))
    aad = f"sentinel:cred:v1:{tenant_id}:{connector_id}".encode("utf-8")
    raw = AESGCM(dek).decrypt(nonce, ct, aad)
    decoded = json.loads(raw.decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("Decrypted credentials payload must be a JSON object")
    return decoded


_NON_SECRET_DISPLAY_KEYS = frozenset({"client_email", "project_id", "username", "auth_type"})


def _mask_secret_value(val: str) -> str:
    stripped = val.strip()
    if len(stripped) > 8:
        return f"****{stripped[-4:]}"
    return "********"


def mask_credentials(credentials: dict[str, Any]) -> dict[str, Any]:
    """Produce a safe API-display dictionary without revealing secret values."""
    masked: dict[str, Any] = {}
    for key, value in credentials.items():
        if value is None or value == "":
            continue
        if isinstance(value, dict):
            nested: dict[str, Any] = {}
            for sub_k, sub_v in value.items():
                if isinstance(sub_v, str) and sub_v.strip():
                    nested[sub_k] = sub_v if sub_k in _NON_SECRET_DISPLAY_KEYS else _mask_secret_value(sub_v)
            masked[key] = nested
        elif isinstance(value, str):
            masked[key] = value if key in _NON_SECRET_DISPLAY_KEYS else _mask_secret_value(value)
        else:
            masked[key] = "********"
    return masked
