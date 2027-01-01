"""API routes for tenant-scoped mail connector management and 'Report Phishing' intake."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.core.auth import AuthUser, resolve_current_user
from app.core.config import settings
from app.core.limiter import limiter
from app.core.permissions import has_permission, require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository
from app.models.connector import MailConnector
from app.schemas.connector import (
    ConnectorCreateRequest,
    ConnectorListResponse,
    ConnectorResponse,
    ConnectorSubscriptionRequest,
    ConnectorSubscriptionResponse,
    ConnectorSyncResponse,
    ConnectorTestResponse,
    ConnectorUpdateRequest,
    KeyRotationResponse,
    ReportPhishingResponse,
)
from app.services.audit import record_audit_log
from app.services.connectors.base import (
    SyncBatchSummary,
    ingest_email_for_connector,
    record_connector_error,
    record_connector_success,
    validate_connector_endpoint,
)
from app.services.connectors.gmail import (
    GmailQuotaError,
    sync_gmail_connector,
    test_gmail_connection,
)
from app.services.connectors.imap import (
    ImapAuthError,
    sync_imap_connector,
    test_imap_connection,
)
from app.services.connectors.m365_graph import (
    ensure_m365_subscription,
    sync_m365_connector,
    test_m365_connection,
)
from app.services.connectors.phishing_intake import (
    build_safe_acknowledgment,
    extract_forwarded_message,
)
from app.services.connectors.secrets import (
    rotate_tenant_keys,
    seal_connector_credentials,
    unseal_connector_credentials,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["connectors"])


def require_connectors_enabled() -> None:
    """Fail closed when CONNECTORS_ENABLED is disabled."""
    if not settings.CONNECTORS_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Mail ingestion connectors are disabled (set CONNECTORS_ENABLED=true with CREDENTIALS_MASTER_KEY to enable)",
        )


def _validate_connector_policy(
    *,
    connector_type: str,
    read_only: bool,
    config: dict,
) -> None:
    """Enforce read-only invariant and SSRF-safe custom endpoints at configuration time."""
    if not read_only:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Phase 5 mail connectors are strictly read-only; read_only=false is not permitted",
        )
    if connector_type == "m365":
        for key in ("authority_base_url", "graph_base_url"):
            val = str(config.get(key) or "").strip()
            if val:
                try:
                    validate_connector_endpoint(val)
                except ValueError as exc:
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    elif connector_type == "gmail":
        for key in ("token_url", "gmail_base_url"):
            val = str(config.get(key) or "").strip()
            if val:
                try:
                    validate_connector_endpoint(val)
                except ValueError as exc:
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    elif connector_type == "imap":
        if config.get("use_tls", True) is False or int(config.get("port") or 993) == 143:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="IMAP connector requires implicit TLS (use_tls=true, port != 143)",
            )
        host = str(config.get("host") or "").strip()
        if host:
            try:
                validate_connector_endpoint(f"https://{host}")
            except ValueError as exc:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/api/v1/connectors",
    response_model=ConnectorResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_connectors_enabled)],
)
def create_connector(
    request: Request,
    payload: ConnectorCreateRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:manage")),
):
    """Register a read-only mail connector with envelope-encrypted credentials."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    _validate_connector_policy(
        connector_type=payload.connector_type,
        read_only=payload.read_only,
        config=payload.config,
    )

    connector = MailConnector(
        id=str(uuid.uuid4()),
        tenant_id=user.tenant_id,
        name=payload.name.strip(),
        connector_type=payload.connector_type,
        enabled=payload.enabled,
        read_only=True,
        config=dict(payload.config),
        health_status="unknown",
    )
    db.add(connector)
    seal_connector_credentials(db, connector, dict(payload.credentials))
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="connector.created",
        resource_type="mail_connector",
        resource_id=connector.id,
        actor=user,
        request=request,
        details={"connector_type": connector.connector_type, "read_only": connector.read_only},
    )
    db.commit()
    db.refresh(connector)
    return connector


@router.get(
    "/api/v1/connectors",
    response_model=ConnectorListResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
def list_connectors(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:read")),
):
    """List tenant-scoped mail connectors with masked credentials."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    query = repo.query_connectors().order_by(MailConnector.created_at.desc(), MailConnector.id.desc())
    total = query.count()
    items = [ConnectorResponse.model_validate(c) for c in query.offset(skip).limit(limit).all()]
    return ConnectorListResponse(items=items, total=total, skip=skip, limit=limit)


@router.get(
    "/api/v1/connectors/{connector_id}",
    response_model=ConnectorResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
def get_connector(
    connector_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:read")),
):
    """Fetch one tenant-scoped mail connector without decrypting credentials."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    return repo.get_connector_or_404(connector_id)


@router.patch(
    "/api/v1/connectors/{connector_id}",
    response_model=ConnectorResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
def update_connector(
    connector_id: str,
    request: Request,
    payload: ConnectorUpdateRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:manage")),
):
    """Update connector configuration or rotate connector secret payload."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    connector = repo.get_connector_or_404(connector_id)

    next_config = payload.config if payload.config is not None else connector.config
    next_ro = payload.read_only if payload.read_only is not None else connector.read_only
    _validate_connector_policy(
        connector_type=connector.connector_type,
        read_only=next_ro,
        config=next_config,
    )

    if payload.name is not None:
        connector.name = payload.name.strip()
    if payload.enabled is not None:
        connector.enabled = payload.enabled
    if payload.config is not None:
        connector.config = dict(payload.config)
    if payload.credentials is not None:
        seal_connector_credentials(db, connector, dict(payload.credentials))

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="connector.updated",
        resource_type="mail_connector",
        resource_id=connector.id,
        actor=user,
        request=request,
        details={"connector_type": connector.connector_type, "enabled": connector.enabled},
    )
    db.commit()
    db.refresh(connector)
    return connector


@router.delete(
    "/api/v1/connectors/{connector_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_connectors_enabled)],
)
def delete_connector(
    connector_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:manage")),
):
    """Delete a tenant-scoped connector and its ingested provenance ledger."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    connector = repo.get_connector_or_404(connector_id)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="connector.deleted",
        resource_type="mail_connector",
        resource_id=connector.id,
        actor=user,
        request=request,
        details={"connector_type": connector.connector_type},
    )
    db.delete(connector)
    db.commit()
    return None


@router.post(
    "/api/v1/connectors/rotate-keys",
    response_model=KeyRotationResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
def rotate_connector_keys(
    request: Request,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:manage")),
):
    """Rotate active tenant DEK wrapped under current CREDENTIALS_MASTER_KEY."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    new_version, rotated_count = rotate_tenant_keys(db, user.tenant_id)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="connector.keys_rotated",
        resource_type="tenant_encryption_key",
        resource_id=user.tenant_id,
        actor=user,
        request=request,
        details={"new_key_version": new_version, "rotated_connectors": rotated_count},
    )
    db.commit()
    return KeyRotationResponse(key_version=new_version, rotated_connectors=rotated_count)


@router.post(
    "/api/v1/connectors/{connector_id}/test",
    response_model=ConnectorTestResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
def test_connector_connection(
    connector_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:manage")),
):
    """Verify connector configuration and credential decryption without mutating mailboxes."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    connector = repo.get_connector_or_404(connector_id)
    ok = False
    detail = ""
    try:
        creds = unseal_connector_credentials(db, connector)
        if connector.connector_type == "phishing_intake":
            has_auth = bool(creds.get("intake_token") or creds.get("webhook_secret"))
            detail = (
                "Phishing intake ready with sealed token/HMAC secret"
                if has_auth
                else "Phishing intake ready (API-key authenticated uploads)"
            )
            ok = True
        elif connector.connector_type == "m365":
            detail = test_m365_connection(db, connector)
            ok = True
        elif connector.connector_type == "gmail":
            detail = test_gmail_connection(db, connector)
            ok = True
        elif connector.connector_type == "imap":
            detail = test_imap_connection(db, connector)
            ok = True
        else:
            detail = f"Connector type {connector.connector_type!r} test adapter not yet registered"
            ok = False
    except Exception as exc:
        detail = record_connector_error(connector, exc)
        ok = False

    if ok:
        record_connector_success(connector)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="connector.tested",
        resource_type="mail_connector",
        resource_id=connector.id,
        actor=user,
        request=request,
        details={"ok": ok, "health_status": connector.health_status},
    )
    db.commit()
    return ConnectorTestResponse(
        connector_id=connector.id,
        ok=ok,
        health_status=connector.health_status,
        detail=detail,
    )


@router.post(
    "/api/v1/connectors/{connector_id}/sync",
    response_model=ConnectorSyncResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
def sync_connector_now(
    connector_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:manage")),
):
    """Trigger incremental read-only sync on a pull connector."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    connector = repo.get_connector_or_404(connector_id)
    if not connector.enabled:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Connector is disabled")

    if connector.connector_type == "phishing_intake":
        record_connector_success(connector)
        record_audit_log(
            db,
            tenant_id=user.tenant_id,
            action="connector.synced",
            resource_type="mail_connector",
            resource_id=connector.id,
            actor=user,
            request=request,
            details={"fetched": 0, "ingested": 0, "note": "push-based intake"},
        )
        db.commit()
        return ConnectorSyncResponse(
            connector_id=connector.id,
            connector_type=connector.connector_type,
            fetched=0,
            ingested=0,
            duplicates=0,
            skipped_errors=0,
            sync_cursor=connector.sync_cursor,
            health_status=connector.health_status,
        )

    pull_runner = {
        "m365": sync_m365_connector,
        "gmail": sync_gmail_connector,
        "imap": sync_imap_connector,
    }.get(connector.connector_type)

    if pull_runner is not None:
        req_id = getattr(request.state, "request_id", None)
        try:
            summary: SyncBatchSummary = pull_runner(db, connector, request_id=req_id)
            record_connector_success(connector)
            record_audit_log(
                db,
                tenant_id=user.tenant_id,
                action="connector.synced",
                resource_type="mail_connector",
                resource_id=connector.id,
                actor=user,
                request=request,
                details={
                    "fetched": summary.fetched,
                    "ingested": summary.ingested,
                    "duplicates": summary.duplicates,
                    "skipped_errors": summary.skipped_errors,
                },
            )
            db.commit()
            return ConnectorSyncResponse(
                connector_id=connector.id,
                connector_type=connector.connector_type,
                fetched=summary.fetched,
                ingested=summary.ingested,
                duplicates=summary.duplicates,
                skipped_errors=summary.skipped_errors,
                sync_cursor=connector.sync_cursor,
                health_status=connector.health_status,
            )
        except HTTPException:
            raise
        except GmailQuotaError as exc:
            err_msg = record_connector_error(connector, exc)
            db.commit()
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=err_msg) from exc
        except ImapAuthError as exc:
            err_msg = record_connector_error(connector, exc)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=err_msg,
                headers={"X-Auth-Scope": "upstream-connector"},
            ) from exc
        except Exception as exc:
            err_msg = record_connector_error(connector, exc)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE
                if "HTTP 429" in err_msg
                else status.HTTP_502_BAD_GATEWAY,
                detail=err_msg,
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail=f"Connector sync adapter for {connector.connector_type!r} not enabled in this step",
    )


@router.post(
    "/api/v1/connectors/{connector_id}/subscription",
    response_model=ConnectorSubscriptionResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
def ensure_connector_subscription(
    connector_id: str,
    request: Request,
    payload: ConnectorSubscriptionRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("connectors:manage")),
):
    """Create or renew a read-only M365 Graph webhook subscription."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    connector = repo.get_connector_or_404(connector_id)
    if connector.connector_type != "m365":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook subscriptions are supported only for connector_type='m365'",
        )
    try:
        sub_id, expires_at = ensure_m365_subscription(
            db,
            connector,
            notification_url=payload.notification_url,
            ttl_minutes=payload.ttl_minutes,
        )
        record_audit_log(
            db,
            tenant_id=user.tenant_id,
            action="connector.subscription_updated",
            resource_type="mail_connector",
            resource_id=connector.id,
            actor=user,
            request=request,
            details={"subscription_id": sub_id, "expiration_date_time": expires_at},
        )
        db.commit()
    except Exception as exc:
        err_msg = record_connector_error(connector, exc)
        db.commit()
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=err_msg) from exc
    return ConnectorSubscriptionResponse(
        connector_id=connector.id,
        subscription_id=sub_id,
        expiration_date_time=expires_at,
    )


def _authenticate_phishing_intake(
    db: Session,
    *,
    raw_body: bytes,
    connector_id: Optional[str],
    x_api_key: Optional[str],
    authorization: Optional[str],
    x_sentinel_intake_token: Optional[str],
    x_sentinel_signature: Optional[str],
) -> tuple[str, MailConnector, Optional[AuthUser]]:
    """Authenticate report-phishing caller via user RBAC credential OR connector intake secret."""
    if x_api_key or authorization or settings.DEMO_MODE:
        user = resolve_current_user(x_api_key=x_api_key, authorization=authorization, db=db)
        if not has_permission(user.role, "investigations:create"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: missing required permission investigations:create",
            )
        repo = TenantRepository(db, user.tenant_id)
        repo.require_active_organization()
        if connector_id:
            return user.tenant_id, repo.get_connector_or_404(connector_id), user
        found_conn = (
            repo.query_connectors()
            .filter(MailConnector.connector_type == "phishing_intake", MailConnector.enabled.is_(True))
            .first()
        )
        if found_conn is not None:
            return user.tenant_id, found_conn, user
        created_conn = MailConnector(
            id=str(uuid.uuid4()),
            tenant_id=user.tenant_id,
            name="Default Report Phishing Intake",
            connector_type="phishing_intake",
            enabled=True,
            read_only=True,
            config={"auto_created": True},
            health_status="healthy",
        )
        db.add(created_conn)
        db.flush()
        return user.tenant_id, created_conn, user

    if not connector_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Provide X-API-Key/Authorization or X-Sentinel-Connector-Id with intake credentials",
        )

    connector_lookup = (
        db.query(MailConnector)
        .filter(
            MailConnector.id == connector_id,
            MailConnector.connector_type == "phishing_intake",
            MailConnector.enabled.is_(True),
        )
        .first()
    )
    if connector_lookup is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid intake connector credentials")

    TenantRepository(db, connector_lookup.tenant_id).require_active_organization()
    creds = unseal_connector_credentials(db, connector_lookup)

    token_ok = False
    if x_sentinel_intake_token and creds.get("intake_token"):
        token_ok = secrets.compare_digest(x_sentinel_intake_token.strip(), str(creds["intake_token"]).strip())

    sig_ok = False
    if x_sentinel_signature and creds.get("webhook_secret"):
        provided_sig = x_sentinel_signature.strip()
        if provided_sig.startswith("sha256="):
            expected_sig = "sha256=" + hmac.new(
                str(creds["webhook_secret"]).encode("utf-8"),
                raw_body,
                hashlib.sha256,
            ).hexdigest()
            sig_ok = secrets.compare_digest(provided_sig.lower(), expected_sig.lower())

    if not (token_ok or sig_ok):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid intake token or HMAC signature")

    return connector_lookup.tenant_id, connector_lookup, None


async def _read_intake_payload(request: Request) -> bytes:
    """Read bounded phishing intake bytes from raw message/rfc822, multipart .eml file, or JSON."""
    ctype = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" in ctype:
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Multipart intake requires 'file'")
        data = await upload.read()
        if len(data) > settings.MAX_UPLOAD_SIZE:
            raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Intake upload exceeds MAX_UPLOAD_SIZE")
        return bytes(data)

    raw_body = await request.body()
    if len(raw_body) > settings.MAX_UPLOAD_SIZE:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Intake body exceeds MAX_UPLOAD_SIZE")

    if "application/json" in ctype:
        import json

        try:
            body_obj = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON intake payload") from exc
        if not isinstance(body_obj, dict) or not isinstance(body_obj.get("raw_rfc822"), str):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="JSON intake requires 'raw_rfc822' string")
        return body_obj["raw_rfc822"].encode("utf-8", errors="replace")

    return raw_body


@router.post(
    "/api/v1/ingestion/report-phishing",
    response_model=ReportPhishingResponse,
    dependencies=[Depends(require_connectors_enabled)],
)
@limiter.limit(settings.RATE_LIMIT_UPLOAD)
async def report_phishing_intake(
    request: Request,
    connector_id: Optional[str] = Query(default=None),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    x_sentinel_connector_id: Optional[str] = Header(default=None, alias="X-Sentinel-Connector-Id"),
    x_sentinel_intake_token: Optional[str] = Header(default=None, alias="X-Sentinel-Intake-Token"),
    x_sentinel_signature: Optional[str] = Header(default=None, alias="X-Sentinel-Signature"),
    db: Session = Depends(get_db),
):
    """Ingest a forwarded suspicious email (attached message/rfc822 or inline forward) and emit safe ack."""
    raw_payload = await _read_intake_payload(request)
    if not raw_payload:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Intake payload is empty")

    chosen_conn_id = x_sentinel_connector_id or connector_id
    tenant_id, connector, actor = _authenticate_phishing_intake(
        db,
        raw_body=raw_payload,
        connector_id=chosen_conn_id,
        x_api_key=x_api_key,
        authorization=authorization,
        x_sentinel_intake_token=x_sentinel_intake_token,
        x_sentinel_signature=x_sentinel_signature,
    )

    try:
        extracted_bytes, source_type, reporter_email = extract_forwarded_message(raw_payload)
        req_id = getattr(request.state, "request_id", None)
        ext_msg_key = hashlib.sha256(extracted_bytes).hexdigest()
        outcome = ingest_email_for_connector(
            db,
            tenant_id=tenant_id,
            connector_id=connector.id,
            external_message_id=ext_msg_key,
            raw_bytes=extracted_bytes,
            source_type=source_type,
            request_id=req_id,
        )
        record_connector_success(connector)
        record_audit_log(
            db,
            tenant_id=tenant_id,
            action="ingestion.phishing_reported",
            resource_type="investigation",
            resource_id=outcome.investigation_id,
            actor=actor,
            request=request,
            details={
                "connector_id": connector.id,
                "source_type": outcome.source_type,
                "duplicate": outcome.duplicate,
                "content_sha256": outcome.content_sha256,
            },
        )
        db.commit()
    except HTTPException:
        raise
    except ValueError as exc:
        record_connector_error(connector, exc)
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    ack = build_safe_acknowledgment(
        recipient=reporter_email,
        external_id=outcome.external_id,
        status=outcome.status,
        verdict=outcome.verdict,
        duplicate=outcome.duplicate,
    )
    return ReportPhishingResponse(
        investigation_id=outcome.investigation_id,
        external_id=outcome.external_id,
        status=outcome.status,
        duplicate=outcome.duplicate,
        source_type=outcome.source_type,
        internet_message_id=outcome.internet_message_id,
        content_sha256=outcome.content_sha256,
        acknowledgment=ack,
    )


_GRAPH_VALIDATION_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-:=+/]{1,512}$")


@router.post(
    "/api/v1/ingestion/m365/webhook",
    dependencies=[Depends(require_connectors_enabled)],
)
async def m365_webhook_notification(
    request: Request,
    validation_token: Optional[str] = Query(default=None, alias="validationToken"),
    db: Session = Depends(get_db),
):
    """Handle Microsoft Graph subscription validation handshake and delta-triggering change notifications."""
    if validation_token is not None:
        cleaned = validation_token.strip()
        if not _GRAPH_VALIDATION_TOKEN_RE.fullmatch(cleaned):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Graph validationToken")
        return PlainTextResponse(content=cleaned, status_code=200)

    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid Graph webhook JSON") from exc

    notifications = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(notifications, list) or not notifications:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing webhook notifications list")

    m365_connectors = (
        db.query(MailConnector)
        .filter(MailConnector.connector_type == "m365", MailConnector.enabled.is_(True))
        .all()
    )
    matched_connectors: dict[str, MailConnector] = {}
    for item in notifications[:25]:
        if not isinstance(item, dict):
            continue
        sub_id = str(item.get("subscriptionId") or "").strip()
        provided_state = str(item.get("clientState") or "").strip()
        if not (sub_id and provided_state):
            continue
        for conn in m365_connectors:
            cfg = conn.config or {}
            if str(cfg.get("subscription_id") or "").strip() != sub_id:
                continue
            creds = unseal_connector_credentials(db, conn)
            expected_state = str(creds.get("subscription_client_state") or "").strip()
            if expected_state and secrets.compare_digest(provided_state, expected_state):
                TenantRepository(db, conn.tenant_id).require_active_organization()
                matched_connectors[conn.id] = conn

    if not matched_connectors:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Graph subscription notification")

    req_id = getattr(request.state, "request_id", None)
    synced_summary: list[dict[str, int | str]] = []
    for conn in matched_connectors.values():
        summary = sync_m365_connector(db, conn, request_id=req_id)
        record_connector_success(conn)
        record_audit_log(
            db,
            tenant_id=conn.tenant_id,
            action="ingestion.m365_webhook",
            resource_type="mail_connector",
            resource_id=conn.id,
            actor=None,
            request=request,
            details={"fetched": summary.fetched, "ingested": summary.ingested, "duplicates": summary.duplicates},
        )
        synced_summary.append({"connector_id": conn.id, "ingested": summary.ingested, "duplicates": summary.duplicates})
    db.commit()
    return {"status": "accepted", "synced": synced_summary}
