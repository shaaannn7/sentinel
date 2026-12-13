"""Configuration, strict endpoint validation, and secret masking for Gmail CLI OAuth."""

from __future__ import annotations

import json
import logging
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"

DEFAULT_GOOGLE_AUTH_BASE = "https://accounts.google.com"
DEFAULT_GOOGLE_OAUTH_BASE = "https://oauth2.googleapis.com"
DEFAULT_GMAIL_API_BASE = "https://gmail.googleapis.com"

_ALLOWED_AUTH_HOSTS = frozenset({"accounts.google.com"})
_ALLOWED_OAUTH_HOSTS = frozenset({"oauth2.googleapis.com"})
_ALLOWED_API_HOSTS = frozenset({"gmail.googleapis.com"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class GmailConfigError(RuntimeError):
    """Raised when Gmail client credentials or base endpoints are missing or unsafe."""


@dataclass(frozen=True)
class GmailEndpointConfig:
    """Validated Gmail and Google OAuth endpoints."""

    auth_base: str
    oauth_base: str
    api_base: str
    using_custom_override: bool


@dataclass(frozen=True)
class GmailOAuthClientConfig:
    """User-owned Google OAuth Desktop client configuration."""

    client_id: str
    client_secret: Optional[str] = None
    source: str = "env"


def mask_secret(value: Optional[str], *, keep_suffix: int = 4) -> str:
    """Return a strictly masked representation showing at most the trailing suffix."""
    cleaned = (value or "").strip()
    if not cleaned:
        return "(not set)"
    if len(cleaned) <= max(8, keep_suffix * 2):
        return "****"
    return f"****{cleaned[-keep_suffix:]}"


def default_config_dir() -> Path:
    """Resolve SENTINEL user config directory safely across platforms and tests."""
    override = os.environ.get("SENTINEL_CONFIG_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "sentinel"
    return Path.home() / ".config" / "sentinel"


def default_client_config_path() -> Path:
    """Return optional user-owned Gmail OAuth client config file path."""
    override = os.environ.get("SENTINEL_GMAIL_CLIENT_CONFIG", "").strip()
    if override:
        return Path(override).expanduser()
    return default_config_dir() / "gmail_client.json"


def _validate_base_url(
    raw_url: str,
    *,
    env_name: str,
    allowed_prod_hosts: frozenset[str],
) -> tuple[str, bool]:
    cleaned = raw_url.strip().rstrip("/")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise GmailConfigError(f"{env_name} is not a valid URL: {exc}") from exc
    if not parsed.scheme or not parsed.netloc or not parsed.hostname:
        raise GmailConfigError(f"{env_name} must be a valid URL with scheme and host")
    if parsed.username or parsed.password:
        raise GmailConfigError(f"{env_name} must not embed credentials in URL userinfo")
    if parsed.query or parsed.fragment:
        raise GmailConfigError(f"{env_name} must not contain query or fragment components")

    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    is_loopback = host in _LOOPBACK_HOSTS

    if host in allowed_prod_hosts:
        if scheme != "https":
            raise GmailConfigError(f"{env_name} targeting Google endpoints must use https://")
        if parsed.port not in (None, 443) or parsed.path not in ("", "/"):
            raise GmailConfigError(
                f"{env_name} targeting Google endpoints must be a root HTTPS origin without custom port or path"
            )
        return cleaned, False

    if is_loopback:
        if scheme not in ("http", "https"):
            raise GmailConfigError(f"{env_name} loopback override must use http:// or https://")
        logger.warning(
            "SECURITY WARNING: %s overridden to loopback test endpoint (%s). Do not use in production.",
            env_name,
            cleaned,
        )
        return cleaned, True

    raise GmailConfigError(
        f"{env_name} host {host!r} is not permitted; only official Google hosts or loopback test overrides are allowed"
    )


def resolve_gmail_endpoints() -> GmailEndpointConfig:
    """Resolve and validate Google OAuth, auth, and Gmail API base URLs."""
    raw_oauth = os.environ.get("GOOGLE_OAUTH_BASE", "").strip()
    raw_auth = os.environ.get("GOOGLE_AUTH_BASE", "").strip()
    raw_api = os.environ.get("GMAIL_API_BASE", "").strip()

    # Allow GOOGLE_OAUTH_BASE alone to override both auth UI and token/revoke endpoints for test fakes.
    effective_oauth = raw_oauth or DEFAULT_GOOGLE_OAUTH_BASE
    effective_auth = raw_auth or raw_oauth or DEFAULT_GOOGLE_AUTH_BASE
    effective_api = raw_api or DEFAULT_GMAIL_API_BASE

    oauth_base, custom_oauth = _validate_base_url(
        effective_oauth,
        env_name="GOOGLE_OAUTH_BASE",
        allowed_prod_hosts=_ALLOWED_OAUTH_HOSTS,
    )
    auth_base, custom_auth = _validate_base_url(
        effective_auth,
        env_name="GOOGLE_AUTH_BASE" if raw_auth else "GOOGLE_OAUTH_BASE",
        allowed_prod_hosts=_ALLOWED_AUTH_HOSTS,
    )
    api_base, custom_api = _validate_base_url(
        effective_api,
        env_name="GMAIL_API_BASE",
        allowed_prod_hosts=_ALLOWED_API_HOSTS,
    )

    return GmailEndpointConfig(
        auth_base=auth_base,
        oauth_base=oauth_base,
        api_base=api_base,
        using_custom_override=custom_oauth or custom_auth or custom_api,
    )


def _check_strict_file_permissions(path: Path) -> None:
    """Refuse to read secrets from symlinks or group/world-accessible files on POSIX."""
    if path.is_symlink():
        raise GmailConfigError(f"Refusing symlink credential file: {path}")
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise GmailConfigError(
                f"Credential file {path} has permissive mode {oct(mode)}; run: chmod 600 {path}"
            )


def load_gmail_client_config() -> GmailOAuthClientConfig:
    """Load user-owned Google Desktop OAuth client ID (and optional secret) from env or 0600 file."""
    env_id = os.environ.get("GMAIL_CLIENT_ID", "").strip()
    env_secret = os.environ.get("GMAIL_CLIENT_SECRET", "").strip() or None
    if env_id:
        return GmailOAuthClientConfig(client_id=env_id, client_secret=env_secret, source="env")

    cfg_path = default_client_config_path()
    if cfg_path.is_symlink() or cfg_path.exists():
        _check_strict_file_permissions(cfg_path)
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise GmailConfigError(f"Could not parse {cfg_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise GmailConfigError(f"Client config {cfg_path} must be a JSON object")
        # Support direct keys or Google's downloaded {"installed": {...}} Desktop JSON structure.
        node = data.get("installed") if isinstance(data.get("installed"), dict) else data
        client_id = str(node.get("client_id") or "").strip()
        client_secret = str(node.get("client_secret") or "").strip() or None
        if not client_id:
            raise GmailConfigError(f"Client config {cfg_path} is missing client_id")
        return GmailOAuthClientConfig(
            client_id=client_id,
            client_secret=client_secret,
            source=str(cfg_path),
        )

    raise GmailConfigError(
        "Gmail OAuth client ID is not configured. Set GMAIL_CLIENT_ID (and GMAIL_CLIENT_SECRET if issued) "
        f"or place a 0600 JSON file at {cfg_path}. See docs/integrations/gmail.md for setup steps."
    )
