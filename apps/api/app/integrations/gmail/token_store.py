"""Secure credential and metadata storage for Gmail CLI integration."""

from __future__ import annotations

import json
import logging
import os
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from app.integrations.gmail.config import default_config_dir, mask_secret

logger = logging.getLogger(__name__)

_KEYRING_SERVICE = "sentinel-gmail"
_ACTIVE_METADATA_FILENAME = "gmail_metadata.json"
_FALLBACK_TOKENS_FILENAME = "gmail_tokens.json"


class GmailTokenStoreError(RuntimeError):
    """Raised when local credential storage has unsafe permissions or cannot be read/written."""


@dataclass(frozen=True)
class GmailCredentials:
    """In-memory Gmail OAuth credentials; never log or serialize via __repr__."""

    email: str
    granted_scope: str
    refresh_token: str
    access_token: Optional[str] = None
    expires_at: Optional[float] = None
    backend: str = "file"

    def __repr__(self) -> str:
        return (
            f"GmailCredentials(email={self.email!r}, scope={self.granted_scope!r}, "
            f"refresh_token={mask_secret(self.refresh_token)!r}, backend={self.backend!r})"
        )


@dataclass(frozen=True)
class GmailAccountSummary:
    """Safe non-secret status summary suitable for terminal/JSON output."""

    connected: bool
    email: Optional[str]
    granted_scope: Optional[str]
    backend: str
    token_suffix: str
    token_expires_at: Optional[str]
    file_mode_octal: Optional[str]
    notice: Optional[str] = None


def _ensure_secure_dir(dir_path: Path) -> None:
    if dir_path.is_symlink():
        raise GmailTokenStoreError(f"Refusing symlink config directory: {dir_path}")
    dir_path.mkdir(parents=True, exist_ok=True)
    if dir_path.is_symlink():
        raise GmailTokenStoreError(f"Refusing symlink config directory: {dir_path}")
    if os.name == "posix":
        os.chmod(dir_path, 0o700)
        mode = stat.S_IMODE(dir_path.stat().st_mode)
        if mode & 0o077:
            raise GmailTokenStoreError(
                f"Config directory {dir_path} has unsafe permissions {oct(mode)}; expected 0o700"
            )


def _check_secure_file(file_path: Path) -> None:
    if file_path.is_symlink():
        raise GmailTokenStoreError(f"Refusing symlink credential file: {file_path}")
    if os.name == "posix":
        mode = stat.S_IMODE(file_path.stat().st_mode)
        if mode & 0o077:
            raise GmailTokenStoreError(
                f"Credential file {file_path} has unsafe permissions {oct(mode)}; run: chmod 600 {file_path}"
            )


def _write_secure_json(file_path: Path, payload: dict[str, Any]) -> None:
    _ensure_secure_dir(file_path.parent)
    if file_path.exists() and file_path.is_symlink():
        raise GmailTokenStoreError(f"Refusing symlink target file: {file_path}")

    tmp_path = file_path.with_name(
        f".{file_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    )
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    if os.name == "posix":
        os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, file_path)
    if os.name == "posix":
        os.chmod(file_path, 0o600)


def _read_json_if_exists(file_path: Path, *, enforce_0600: bool) -> dict[str, Any]:
    if file_path.is_symlink():
        raise GmailTokenStoreError(f"Refusing symlink credential file: {file_path}")
    if not file_path.exists():
        return {}
    if enforce_0600:
        _check_secure_file(file_path)
    try:
        parsed = json.loads(file_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise GmailTokenStoreError(f"Corrupt Gmail store file at {file_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GmailTokenStoreError(f"Invalid Gmail store format at {file_path}")
    return parsed


def _probe_keyring() -> Any | None:
    """Return usable keyring module when installed and backed by a real secret store."""
    if os.environ.get("SENTINEL_GMAIL_DISABLE_KEYRING", "").strip().lower() in ("1", "true", "yes"):
        return None
    try:
        import keyring  # type: ignore[import-not-found]

        backend = keyring.get_keyring()
        backend_mod = type(backend).__module__
        if "fail" in backend_mod or "null" in backend_mod:
            return None
        return keyring
    except Exception:
        return None


class GmailTokenStore:
    """Stores Gmail OAuth tokens in OS keyring (when available) or a 0600 file fallback."""

    def __init__(self, config_dir: Optional[Path] = None) -> None:
        self.config_dir = config_dir or default_config_dir()
        self.meta_path = self.config_dir / _ACTIVE_METADATA_FILENAME
        self.tokens_path = self.config_dir / _FALLBACK_TOKENS_FILENAME

    def save(self, creds: GmailCredentials) -> tuple[str, bool]:
        """Persist credentials securely. Returns (backend_used, fallback_notice_needed)."""
        meta = _read_json_if_exists(self.meta_path, enforce_0600=False)
        existing_notice = bool(meta.get("file_fallback_notice_shown", False))

        secret_payload = json.dumps(
            {
                "refresh_token": creds.refresh_token,
                "access_token": creds.access_token,
                "expires_at": creds.expires_at,
                "granted_scope": creds.granted_scope,
            },
            separators=(",", ":"),
        )

        kr = _probe_keyring()
        backend_used = "file"
        show_notice = False
        if kr is not None:
            try:
                kr.set_password(_KEYRING_SERVICE, creds.email, secret_payload)
                backend_used = "keyring"
                # Remove any stale plaintext fallback entry for this email if keyring succeeded.
                if self.tokens_path.exists():
                    tokens_data = _read_json_if_exists(self.tokens_path, enforce_0600=True)
                    accounts = tokens_data.get("accounts") or {}
                    if isinstance(accounts, dict) and creds.email in accounts:
                        accounts.pop(creds.email, None)
                        if accounts:
                            _write_secure_json(self.tokens_path, {"accounts": accounts})
                        else:
                            self.tokens_path.unlink(missing_ok=True)
            except Exception as exc:
                logger.debug("Keyring save failed, falling back to 0600 file: %s", type(exc).__name__)
                backend_used = "file"

        if backend_used == "file":
            tokens_data = _read_json_if_exists(self.tokens_path, enforce_0600=True)
            accounts = tokens_data.get("accounts")
            if not isinstance(accounts, dict):
                accounts = {}
            accounts[creds.email] = {
                "refresh_token": creds.refresh_token,
                "access_token": creds.access_token,
                "expires_at": creds.expires_at,
                "granted_scope": creds.granted_scope,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            _write_secure_json(self.tokens_path, {"accounts": accounts})
            show_notice = not existing_notice

        meta_out = {
            "active_email": creds.email,
            "granted_scope": creds.granted_scope,
            "backend": backend_used,
            "file_fallback_notice_shown": bool(existing_notice or show_notice),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        _write_secure_json(self.meta_path, meta_out)
        return backend_used, show_notice

    def load(self, email: Optional[str] = None) -> Optional[GmailCredentials]:
        """Load active or specified Gmail credentials without ever exposing secrets in errors."""
        meta = _read_json_if_exists(self.meta_path, enforce_0600=False)
        target_email = (email or str(meta.get("active_email") or "")).strip()
        if not target_email:
            return None

        preferred_backend = str(meta.get("backend") or "file")
        granted_scope = str(meta.get("granted_scope") or "")

        if preferred_backend == "keyring":
            kr = _probe_keyring()
            if kr is not None:
                try:
                    raw_secret = kr.get_password(_KEYRING_SERVICE, target_email)
                    if raw_secret:
                        parsed = json.loads(raw_secret)
                        refresh = str(parsed.get("refresh_token") or "").strip()
                        if refresh:
                            exp_val = parsed.get("expires_at")
                            return GmailCredentials(
                                email=target_email,
                                granted_scope=str(parsed.get("granted_scope") or granted_scope),
                                refresh_token=refresh,
                                access_token=str(parsed.get("access_token") or "") or None,
                                expires_at=float(exp_val) if exp_val is not None else None,
                                backend="keyring",
                            )
                except Exception as exc:
                    raise GmailTokenStoreError(
                        f"Could not read credentials from keyring ({type(exc).__name__})"
                    ) from exc

        tokens_data = _read_json_if_exists(self.tokens_path, enforce_0600=True)
        accounts = tokens_data.get("accounts")
        if not isinstance(accounts, dict):
            return None
        entry = accounts.get(target_email)
        if not isinstance(entry, dict):
            return None
        refresh = str(entry.get("refresh_token") or "").strip()
        if not refresh:
            return None
        return GmailCredentials(
            email=target_email,
            granted_scope=str(entry.get("granted_scope") or granted_scope),
            refresh_token=refresh,
            access_token=str(entry.get("access_token") or "") or None,
            expires_at=float(entry["expires_at"]) if entry.get("expires_at") is not None else None,
            backend="file",
        )

    def delete(self, email: Optional[str] = None) -> Optional[str]:
        """Remove stored credentials for active or specified account from all local stores."""
        meta = _read_json_if_exists(self.meta_path, enforce_0600=False)
        target_email = (email or str(meta.get("active_email") or "")).strip() or None

        kr = _probe_keyring()
        if kr is not None and target_email:
            try:
                kr.delete_password(_KEYRING_SERVICE, target_email)
            except Exception:
                pass

        if self.tokens_path.exists():
            if target_email:
                try:
                    tokens_data = _read_json_if_exists(self.tokens_path, enforce_0600=True)
                    accounts = tokens_data.get("accounts") or {}
                    if isinstance(accounts, dict):
                        accounts.pop(target_email, None)
                    if isinstance(accounts, dict) and accounts:
                        _write_secure_json(self.tokens_path, {"accounts": accounts})
                    else:
                        self.tokens_path.unlink(missing_ok=True)
                except GmailTokenStoreError:
                    # During explicit disconnect, still ensure the token file is deleted cleanly.
                    self.tokens_path.unlink(missing_ok=True)
            else:
                self.tokens_path.unlink(missing_ok=True)

        self.meta_path.unlink(missing_ok=True)
        return target_email

    def status(self) -> GmailAccountSummary:
        """Return safe credential status without exposing tokens."""
        creds = self.load()
        if creds is None:
            return GmailAccountSummary(
                connected=False,
                email=None,
                granted_scope=None,
                backend="none",
                token_suffix="(none)",
                token_expires_at=None,
                file_mode_octal=None,
            )

        mode_str: Optional[str] = None
        if creds.backend == "file" and self.tokens_path.exists() and os.name == "posix":
            mode_str = oct(stat.S_IMODE(self.tokens_path.stat().st_mode))

        exp_iso: Optional[str] = None
        if creds.expires_at is not None:
            exp_iso = datetime.fromtimestamp(creds.expires_at, tz=timezone.utc).isoformat()

        return GmailAccountSummary(
            connected=True,
            email=creds.email,
            granted_scope=creds.granted_scope,
            backend=creds.backend,
            token_suffix=mask_secret(creds.refresh_token),
            token_expires_at=exp_iso,
            file_mode_octal=mode_str,
        )

    @contextmanager
    def account_lock(self, email: str) -> Iterator[None]:
        """Prevent concurrent Gmail operations/scans on the same mailbox via exclusive lock."""
        _ensure_secure_dir(self.config_dir)
        safe_key = "".join(ch if ch.isalnum() else "_" for ch in email.lower())[:48]
        lock_path = self.config_dir / f".gmail_{safe_key}.lock"
        if lock_path.is_symlink():
            raise GmailTokenStoreError(f"Refusing symlink lock file: {lock_path}")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(lock_path, flags, 0o600)
        try:
            if os.name == "posix":
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise GmailTokenStoreError(
                        f"Another Gmail scan is already running for {email}."
                    ) from exc
            yield
        finally:
            if os.name == "posix":
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)
