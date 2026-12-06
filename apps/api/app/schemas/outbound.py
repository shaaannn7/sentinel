"""Pydantic schemas for outbound integrations, delivery logs, dispatch, and analyst feedback."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IntegrationType = Literal["slack", "teams", "webhook", "jira", "servicenow"]
FeedbackLabel = Literal["correct", "false_positive", "false_negative"]


class OutboundIntegrationCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    integration_type: IntegrationType
    enabled: bool = True
    rules: dict[str, Any] = Field(default_factory=dict)
    config: dict[str, Any] = Field(default_factory=dict)
    credentials: dict[str, Any] = Field(default_factory=dict)


class OutboundIntegrationUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    enabled: bool | None = None
    rules: dict[str, Any] | None = None
    config: dict[str, Any] | None = None
    credentials: dict[str, Any] | None = None


class OutboundIntegrationResponse(BaseModel):
    id: str
    tenant_id: str
    name: str
    integration_type: str
    enabled: bool
    rules: dict[str, Any]
    config: dict[str, Any]
    credentials_masked: dict[str, Any]
    health_status: str
    last_delivery_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class OutboundIntegrationListResponse(BaseModel):
    items: list[OutboundIntegrationResponse]
    total: int
    skip: int
    limit: int


class DeliveryLogResponse(BaseModel):
    id: str
    tenant_id: str
    integration_id: str
    investigation_id: str | None = None
    event_type: str
    status: str
    attempt_count: int
    http_status: int | None = None
    external_reference: str | None = None
    error_summary: str | None = None
    payload_digest: str | None = None
    delivered_at: datetime | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class DeliveryLogListResponse(BaseModel):
    items: list[DeliveryLogResponse]
    total: int
    skip: int
    limit: int


class OutboundDispatchRequest(BaseModel):
    integration_id: str | None = None
    ignore_rules: bool = False


class OutboundDispatchResponse(BaseModel):
    investigation_id: str
    dispatched: int
    delivered: int
    failed: int
    deliveries: list[DeliveryLogResponse]


class FeedbackCreateRequest(BaseModel):
    label: FeedbackLabel
    reason: str | None = Field(default=None, max_length=1000)


class FeedbackResponse(BaseModel):
    id: str
    tenant_id: str
    investigation_id: str
    user_id: str | None = None
    actor_name: str
    label: str
    reason: str | None = None
    verdict_at_feedback: str
    risk_score_at_feedback: float
    model_version: str | None = None
    score_version: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class FeedbackListResponse(BaseModel):
    items: list[FeedbackResponse]
    total: int
    skip: int
    limit: int
    summary: dict[str, int]
