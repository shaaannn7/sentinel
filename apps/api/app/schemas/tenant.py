"""Pydantic schemas for tenant lifecycle, storage policy, and retention endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class TenantSettingsResponse(BaseModel):
    id: str
    slug: str
    name: str
    is_active: bool
    store_raw_email: bool
    retention_days: Optional[int] = None
    allow_third_party_ai: bool = False
    global_store_raw_email: bool
    effective_store_raw_email: bool
    created_at: datetime
    updated_at: datetime


class TenantSettingsUpdateRequest(BaseModel):
    store_raw_email: Optional[bool] = None
    retention_days: Optional[int] = Field(default=None, ge=1, le=3650)
    allow_third_party_ai: Optional[bool] = None


class RetentionPurgeResponse(BaseModel):
    status: str = "purged"
    deleted_investigations: int
    deleted_artifacts: int
    cutoff: Optional[datetime] = None


class TenantOffboardResponse(BaseModel):
    status: str = "offboarded"
    tenant_id: str
    deleted_investigations: int
    deleted_artifacts: int
