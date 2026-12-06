"""Pydantic schemas for API key lifecycle management."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    role: Literal["viewer", "analyst", "admin", "owner"] = "analyst"
    expires_in_days: Optional[int] = Field(default=None, ge=1, le=3650)


class ApiKeySummary(BaseModel):
    id: str
    tenant_id: str
    name: str
    role: str
    key_prefix: str
    is_active: bool
    created_at: datetime
    expires_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    replaced_by_id: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class ApiKeyCreatedResponse(ApiKeySummary):
    api_key: str


class ApiKeyListResponse(BaseModel):
    total: int
    items: list[ApiKeySummary]
