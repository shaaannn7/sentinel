"""Pydantic request and response schemas for mail connectors and phishing intake."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

ConnectorType = Literal["phishing_intake", "m365", "gmail", "imap"]
HealthStatus = Literal["unknown", "healthy", "degraded", "error"]


class ConnectorCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    connector_type: ConnectorType
    enabled: bool = True
    read_only: bool = True
    config: dict[str, Any] = Field(default_factory=dict)
    credentials: dict[str, Any] = Field(default_factory=dict)


class ConnectorUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    enabled: bool | None = None
    read_only: bool | None = None
    config: dict[str, Any] | None = None
    credentials: dict[str, Any] | None = None


class ConnectorResponse(BaseModel):
    id: str
    tenant_id: str
    name: str
    connector_type: str
    enabled: bool
    read_only: bool
    config: dict[str, Any]
    credentials_masked: dict[str, Any]
    sync_cursor: str | None = None
    health_status: str
    last_sync_at: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ConnectorListResponse(BaseModel):
    items: list[ConnectorResponse]
    total: int
    skip: int
    limit: int


class ConnectorTestResponse(BaseModel):
    connector_id: str
    ok: bool
    health_status: str
    detail: str


class ConnectorSyncResponse(BaseModel):
    connector_id: str
    connector_type: str
    fetched: int
    ingested: int
    duplicates: int
    skipped_errors: int
    sync_cursor: str | None = None
    health_status: str


class KeyRotationResponse(BaseModel):
    key_version: int
    rotated_connectors: int


class SafeAcknowledgment(BaseModel):
    recipient: str | None = None
    subject: str
    body: str


class ConnectorSubscriptionRequest(BaseModel):
    notification_url: str = Field(..., min_length=8, max_length=1024)
    ttl_minutes: int = Field(default=1440, ge=15, le=4230)


class ConnectorSubscriptionResponse(BaseModel):
    connector_id: str
    subscription_id: str
    expiration_date_time: str


class ReportPhishingResponse(BaseModel):
    investigation_id: str
    external_id: str
    status: str
    duplicate: bool
    source_type: str
    internet_message_id: str | None = None
    content_sha256: str
    acknowledgment: SafeAcknowledgment
