"""Database-backed tenant DEK provisioning, credential sealing, and key rotation."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.db.tenant import TenantRepository
from app.models.connector import MailConnector, TenantEncryptionKey
from app.models.outbound import OutboundIntegration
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


def _seal_model_credentials(
    db: Session,
    *,
    tenant_id: str,
    entity_id: str,
    obj: MailConnector | OutboundIntegration,
    credentials: dict[str, Any],
) -> None:
    if not credentials:
        obj.encrypted_credentials = None
        obj.credentials_key_id = None
        obj.credentials_masked = {}
        return
    key_rec, dek = get_or_create_active_dek(db, tenant_id)
    obj.encrypted_credentials = encrypt_credentials_payload(
        credentials,
        dek=dek,
        tenant_id=tenant_id,
        connector_id=entity_id,
        key_id=key_rec.id,
    )
    obj.credentials_key_id = key_rec.id
    obj.credentials_masked = mask_credentials(credentials)


def _unseal_model_credentials(
    db: Session,
    *,
    tenant_id: str,
    entity_id: str,
    obj: MailConnector | OutboundIntegration,
) -> dict[str, Any]:
    if not obj.encrypted_credentials:
        return {}
    payload = json.loads(obj.encrypted_credentials)
    key_id = str(payload.get("key_id") or obj.credentials_key_id or "")
    if not key_id:
        raise ValueError("Encrypted credentials payload is missing key_id")
    repo = TenantRepository(db, tenant_id)
    key_rec = (
        repo.query_encryption_keys()
        .filter(TenantEncryptionKey.id == key_id)
        .first()
    )
    if key_rec is None:
        raise ValueError("Bound tenant encryption key not found")
    dek = unwrap_dek(key_rec.wrapped_dek, tenant_id=tenant_id, key_id=key_rec.id)
    return decrypt_credentials_payload(
        obj.encrypted_credentials,
        dek=dek,
        tenant_id=tenant_id,
        connector_id=entity_id,
    )


def seal_connector_credentials(
    db: Session,
    connector: MailConnector,
    credentials: dict[str, Any],
) -> None:
    """Encrypt credentials into connector row and store non-secret masked summary."""
    _seal_model_credentials(
        db,
        tenant_id=connector.tenant_id,
        entity_id=connector.id,
        obj=connector,
        credentials=credentials,
    )


def unseal_connector_credentials(
    db: Session,
    connector: MailConnector,
) -> dict[str, Any]:
    """Decrypt connector credentials using the bound TenantEncryptionKey."""
    return _unseal_model_credentials(
        db,
        tenant_id=connector.tenant_id,
        entity_id=connector.id,
        obj=connector,
    )


def seal_outbound_credentials(
    db: Session,
    integration: OutboundIntegration,
    credentials: dict[str, Any],
) -> None:
    """Encrypt outbound integration secrets into the row and store a masked summary."""
    _seal_model_credentials(
        db,
        tenant_id=integration.tenant_id,
        entity_id=integration.id,
        obj=integration,
        credentials=credentials,
    )


def unseal_outbound_credentials(
    db: Session,
    integration: OutboundIntegration,
) -> dict[str, Any]:
    """Decrypt outbound integration credentials using the bound TenantEncryptionKey."""
    return _unseal_model_credentials(
        db,
        tenant_id=integration.tenant_id,
        entity_id=integration.id,
        obj=integration,
    )


def rotate_tenant_keys(db: Session, tenant_id: str) -> tuple[int, int]:
    """Mint a fresh tenant DEK wrapped under current KEK and re-encrypt all tenant secrets."""
    repo = TenantRepository(db, tenant_id)
    existing_keys = repo.query_encryption_keys().all()
    if not existing_keys:
        return 0, 0

    now = datetime.now(timezone.utc)
    max_version = max(k.key_version for k in existing_keys)
    new_key_id = str(uuid.uuid4())
    new_dek = generate_dek()
    wrapped, kek_ver = wrap_dek(new_dek, tenant_id=tenant_id, key_id=new_key_id)

    reencrypted_count = 0
    decrypted_entities: list[tuple[MailConnector | OutboundIntegration, dict[str, Any]]] = []
    for conn in repo.query_connectors().all():
        if conn.encrypted_credentials:
            decrypted_entities.append((conn, unseal_connector_credentials(db, conn)))
    for integ in repo.query_outbound_integrations().all():
        if integ.encrypted_credentials:
            decrypted_entities.append((integ, unseal_outbound_credentials(db, integ)))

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

    for entity, creds in decrypted_entities:
        entity.encrypted_credentials = encrypt_credentials_payload(
            creds,
            dek=new_dek,
            tenant_id=tenant_id,
            connector_id=entity.id,
            key_id=new_rec.id,
        )
        entity.credentials_key_id = new_rec.id
        reencrypted_count += 1

    db.flush()
    return new_rec.key_version, reencrypted_count
