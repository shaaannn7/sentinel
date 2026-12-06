"""Database-backed tenant DEK provisioning, credential sealing, and key rotation."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.tenant import TenantRepository
from app.models.connector import MailConnector, TenantEncryptionKey
from app.services.crypto import (
    decrypt_credentials_payload,
    encrypt_credentials_payload,
    generate_dek,
    mask_credentials,
    unwrap_dek,
    wrap_dek,
)


def get_or_create_active_dek(
    db: Session,
    tenant_id: str,
) -> tuple[TenantEncryptionKey, bytes]:
    """Fetch and unwrap active tenant DEK, or mint and store a new wrapped DEK."""
    repo = TenantRepository(db, tenant_id)
    active = (
        repo.query_encryption_keys()
        .filter(TenantEncryptionKey.is_active.is_(True))
        .order_by(TenantEncryptionKey.key_version.desc())
        .first()
    )
    if active is not None:
        dek = unwrap_dek(active.wrapped_dek, tenant_id=tenant_id, key_id=active.id)
        return active, dek

    key_id = str(uuid.uuid4())
    dek = generate_dek()
    wrapped, kek_ver = wrap_dek(dek, tenant_id=tenant_id, key_id=key_id)
    max_ver_row = (
        repo.query_encryption_keys()
        .order_by(TenantEncryptionKey.key_version.desc())
        .first()
    )
    next_version = (max_ver_row.key_version + 1) if max_ver_row is not None else 1
    rec = TenantEncryptionKey(
        id=key_id,
        tenant_id=tenant_id,
        key_version=next_version,
        wrapped_dek=wrapped,
        kek_version=kek_ver,
        is_active=True,
    )
    db.add(rec)
    db.flush()
    return rec, dek


def seal_connector_credentials(
    db: Session,
    connector: MailConnector,
    credentials: dict[str, Any],
) -> None:
    """Encrypt credentials into connector row and store non-secret masked summary."""
    if not credentials:
        connector.encrypted_credentials = None
        connector.credentials_key_id = None
        connector.credentials_masked = {}
        return
    key_rec, dek = get_or_create_active_dek(db, connector.tenant_id)
    connector.encrypted_credentials = encrypt_credentials_payload(
        credentials,
        dek=dek,
        tenant_id=connector.tenant_id,
        connector_id=connector.id,
        key_id=key_rec.id,
    )
    connector.credentials_key_id = key_rec.id
    connector.credentials_masked = mask_credentials(credentials)


def unseal_connector_credentials(
    db: Session,
    connector: MailConnector,
) -> dict[str, Any]:
    """Decrypt connector credentials using the bound TenantEncryptionKey."""
    if not connector.encrypted_credentials:
        return {}
    payload = json.loads(connector.encrypted_credentials)
    key_id = str(payload.get("key_id") or connector.credentials_key_id or "")
    if not key_id:
        raise ValueError("Encrypted credentials payload is missing key_id")
    repo = TenantRepository(db, connector.tenant_id)
    key_rec = (
        repo.query_encryption_keys()
        .filter(TenantEncryptionKey.id == key_id)
        .first()
    )
    if key_rec is None:
        raise ValueError("Bound tenant encryption key not found")
    dek = unwrap_dek(key_rec.wrapped_dek, tenant_id=connector.tenant_id, key_id=key_rec.id)
    return decrypt_credentials_payload(
        connector.encrypted_credentials,
        dek=dek,
        tenant_id=connector.tenant_id,
        connector_id=connector.id,
    )


def rotate_tenant_keys(db: Session, tenant_id: str) -> tuple[int, int]:
    """Mint a fresh tenant DEK wrapped under current KEK and re-encrypt all tenant connectors."""
    repo = TenantRepository(db, tenant_id)
    existing_keys = repo.query_encryption_keys().all()
    if not existing_keys:
        return 0, 0

    now = datetime.now(timezone.utc)
    max_version = max(k.key_version for k in existing_keys)
    new_key_id = str(uuid.uuid4())
    new_dek = generate_dek()
    wrapped, kek_ver = wrap_dek(new_dek, tenant_id=tenant_id, key_id=new_key_id)

    connectors = repo.query_connectors().all()
    reencrypted_count = 0
    decrypted_by_connector: list[tuple[MailConnector, dict[str, Any]]] = []
    for conn in connectors:
        if conn.encrypted_credentials:
            creds = unseal_connector_credentials(db, conn)
            decrypted_by_connector.append((conn, creds))

    for old_key in existing_keys:
        if old_key.is_active:
            old_key.is_active = False
            old_key.rotated_at = now

    new_rec = TenantEncryptionKey(
        id=new_key_id,
        tenant_id=tenant_id,
        key_version=max_version + 1,
        wrapped_dek=wrapped,
        kek_version=kek_ver,
        is_active=True,
    )
    db.add(new_rec)
    db.flush()

    for conn, creds in decrypted_by_connector:
        conn.encrypted_credentials = encrypt_credentials_payload(
            creds,
            dek=new_dek,
            tenant_id=tenant_id,
            connector_id=conn.id,
            key_id=new_rec.id,
        )
        conn.credentials_key_id = new_rec.id
        reencrypted_count += 1

    db.flush()
    return new_rec.key_version, reencrypted_count
