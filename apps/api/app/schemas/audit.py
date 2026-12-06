"""Pydantic response schemas for append-only tenant audit logs."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class AuditLogEntrySchema(BaseModel):
    id: str
    tenant_id: str
    actor_type: str
    actor_id: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str
    ip_address: str | None = None
    request_id: str | None = None
    details: dict[str, Any]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditLogListResponse(BaseModel):
    total: int
    items: list[AuditLogEntrySchema]
