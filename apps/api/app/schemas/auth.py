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


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=256)
    password: str = Field(min_length=1, max_length=256)
    tenant_slug: str = Field(default="default", min_length=1, max_length=64)
    totp_code: Optional[str] = Field(default=None, max_length=12)


class RefreshRequest(BaseModel):
    refresh_token: Optional[str] = Field(default=None, max_length=512)


class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = Field(default=None, max_length=512)


class UserSummary(BaseModel):
    id: str
    email: str
    display_name: str
    role: str
    tenant_id: str
    totp_enabled: bool
    is_active: bool
    created_at: datetime


class TokenSessionResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 bearer scheme identifier, not a secret
    expires_in: int
    tenant_id: str
    role: str
    user: UserSummary


class MeResponse(BaseModel):
    actor_type: str
    is_authenticated: bool
    tenant_id: str
    role: str
    key_name: str
    user_id: Optional[str] = None
    key_id: Optional[str] = None
    permissions: list[str]


class TotpEnrollResponse(BaseModel):
    secret: str
    otpauth_uri: str


class TotpVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class TotpStatusResponse(BaseModel):
    totp_enabled: bool


class OidcLoginResponse(BaseModel):
    authorization_url: str
    state: str


class UserCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=256)
    display_name: str = Field(min_length=1, max_length=128)
    password: Optional[str] = Field(default=None, min_length=12, max_length=256)
    role: Literal["viewer", "analyst", "admin", "owner"] = "analyst"


class UserRoleUpdateRequest(BaseModel):
    role: Literal["viewer", "analyst", "admin", "owner"]


class UserListResponse(BaseModel):
    total: int
    items: list[UserSummary]
