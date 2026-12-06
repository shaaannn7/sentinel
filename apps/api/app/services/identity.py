"""Identity helpers: scrypt password hashing, TOTP MFA, JWT access tokens, refresh tokens, and OIDC."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Any
from urllib.parse import quote, urlsplit

from fastapi import HTTPException, status

from app.core.config import settings

_EPHEMERAL_DEMO_JWT_SECRET: bytes | None = None
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)


def resolve_jwt_signing_key() -> bytes:
    """Resolve HMAC signing key, failing closed outside DEMO_MODE when JWT_SECRET is unset."""
    global _EPHEMERAL_DEMO_JWT_SECRET
    configured = settings.JWT_SECRET.strip()
    if configured:
        return configured.encode("utf-8")
    if settings.DEMO_MODE:
        if _EPHEMERAL_DEMO_JWT_SECRET is None:
            _EPHEMERAL_DEMO_JWT_SECRET = secrets.token_bytes(32)
        return _EPHEMERAL_DEMO_JWT_SECRET
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Human session authentication requires JWT_SECRET to be configured",
    )


def hash_password(password: str) -> str:
    """Hash a user password with stdlib hashlib.scrypt and a 16-byte CSPRNG salt."""
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    """Verify a password against a scrypt$salt$digest hash in constant time."""
    if not password or not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$", 2)
    if len(parts) != 3:
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except ValueError:
        return False
    actual = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=len(expected),
    )
    return secrets.compare_digest(actual, expected)


def generate_totp_secret() -> str:
    """Generate a base32-encoded 160-bit TOTP shared secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, email: str, issuer: str = "SENTINEL") -> str:
    """Build an otpauth:// URI for authenticator app enrollment."""
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def compute_totp(secret: str, for_time: int | None = None, step: int = 30, digits: int = 6) -> str:
    """Compute RFC 6238 TOTP code for a base32 secret."""
    normalized = secret.strip().upper().replace(" ", "")
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code_int:0{digits}d}"


def verify_totp(secret: str | None, code: str | None, window: int = 1, for_time: int | None = None) -> bool:
    """Verify an RFC 6238 6-digit TOTP code across [-window, +window] steps."""
    if not secret or not code:
        return False
    cleaned = code.strip()
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    ts = int(time.time()) if for_time is None else int(for_time)
    matched = False
    for step_offset in range(-window, window + 1):
        candidate = compute_totp(secret, for_time=ts + (step_offset * 30))
        if secrets.compare_digest(cleaned, candidate):
            matched = True
    return matched


def _sign_jwt(payload: dict[str, Any], key: bytes) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def create_access_token(
    *,
    user_id: str,
    tenant_id: str,
    role: str,
    email: str,
) -> tuple[str, int]:
    """Issue a short-lived HMAC-SHA256 JWT access token and return (token, expires_in_seconds)."""
    key = resolve_jwt_signing_key()
    now = int(time.time())
    ttl_seconds = max(60, int(settings.JWT_ACCESS_MINUTES) * 60)
    payload = {
        "iss": "sentinel",
        "sub": user_id,
        "tenant_id": tenant_id,
        "role": role,
        "email": email,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(16),
    }
    return _sign_jwt(payload, key), ttl_seconds


def decode_access_token(token: str) -> dict[str, Any]:
    """Verify and decode an HMAC-SHA256 JWT access token."""
    key = resolve_jwt_signing_key()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ValueError("Invalid JWT encoding") from exc

    if header.get("alg") != "HS256":
        raise ValueError("Unsupported JWT algorithm")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    if not secrets.compare_digest(provided_sig, expected_sig):
        raise ValueError("Invalid JWT signature")

    now = int(time.time())
    exp = int(payload.get("exp", 0) or 0)
    if exp <= now:
        raise ValueError("Access token expired")
    if payload.get("iss") != "sentinel":
        raise ValueError("Invalid token issuer")
    if not payload.get("sub") or not payload.get("tenant_id"):
        raise ValueError("Missing required JWT claims")
    return dict(payload)


def generate_refresh_token() -> tuple[str, str]:
    """Generate an opaque refresh token and its SHA-256 digest."""
    raw = f"snt_rt_{secrets.token_urlsafe(32)}"
    return raw, hash_refresh_token(raw)


def hash_refresh_token(raw_token: str) -> str:
    """Return hex SHA-256 hash of a refresh token for indexed lookup."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def refresh_expiry_timestamp() -> datetime:
    """Return UTC expiration timestamp for newly issued refresh tokens."""
    return datetime.now(timezone.utc) + timedelta(days=max(1, int(settings.REFRESH_TOKEN_DAYS)))


def create_signed_oidc_state(*, tenant_slug: str, nonce: str) -> str:
    """Create a short-lived HMAC-signed OIDC state token."""
    key = resolve_jwt_signing_key()
    now = int(time.time())
    payload = {
        "iss": "sentinel-oidc-state",
        "tenant_slug": tenant_slug,
        "nonce": nonce,
        "iat": now,
        "exp": now + 600,
        "jti": secrets.token_hex(12),
    }
    return _sign_jwt(payload, key)


def verify_oidc_state(state: str) -> dict[str, Any]:
    """Verify HMAC signature and expiry of an OIDC state parameter."""
    key = resolve_jwt_signing_key()
    parts = state.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid OIDC state")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ValueError("Invalid OIDC state encoding") from exc
    if header.get("alg") != "HS256":
        raise ValueError("Invalid OIDC state algorithm")
    expected_sig = hmac.new(key, f"{header_b64}.{payload_b64}".encode("ascii"), hashlib.sha256).digest()
    if not secrets.compare_digest(provided_sig, expected_sig):
        raise ValueError("Invalid OIDC state signature")
    if payload.get("iss") != "sentinel-oidc-state":
        raise ValueError("Invalid OIDC state issuer")
    if int(payload.get("exp", 0) or 0) <= int(time.time()):
        raise ValueError("OIDC state expired")
    return dict(payload)


def decode_id_token_claims(id_token: str) -> dict[str, Any]:
    """Decode OIDC ID token payload claims (verified via TLS token + userinfo exchange)."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed ID token")
    try:
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as exc:
        raise ValueError("Invalid ID token encoding") from exc
    if not isinstance(payload, dict):
        raise ValueError("Invalid ID token payload")
    return payload


def is_allowed_oidc_endpoint(url: str) -> bool:
    """Validate that an OIDC endpoint uses HTTPS (or localhost HTTP only in DEMO_MODE)."""
    parsed = urlsplit(url.strip())
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if settings.DEMO_MODE and parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}:
        return True
    return False
