/* eslint-disable */
/**
 * AUTO-GENERATED FILE - DO NOT EDIT DIRECTLY.
 * Generated from FastAPI OpenAPI schema by scripts/export_openapi.py
 */

export interface ApiErrorEnvelope {
  error: string;
  code: string;
  request_id: string;
  details?: Array<{
    loc: Array<string | number>;
    msg: string;
    type: string;
  }>;
}

export interface AIAuditSchema {
  agent: string;
  attempt_count: number;
  created_at: string;
  error?: string | null;
  id: string;
  input_evidence_ids: Array<string>;
  model: string;
  output?: Record<string, unknown> | null;
  prompt_version: string;
  validation_status: string;
}

export interface AnalysisStageSchema {
  completed_at?: string | null;
  error?: string | null;
  stage: string;
  started_at: string;
  status: string;
}

export interface ApiKeyCreateRequest {
  expires_in_days?: number | null;
  name: string;
  role?: "viewer" | "analyst" | "admin" | "owner";
}

export interface ApiKeyCreatedResponse {
  api_key: string;
  created_at: string;
  expires_at?: string | null;
  id: string;
  is_active: boolean;
  key_prefix: string;
  name: string;
  replaced_by_id?: string | null;
  revoked_at?: string | null;
  role: string;
  tenant_id: string;
}

export interface ApiKeyListResponse {
  items: Array<ApiKeySummary>;
  total: number;
}

export interface ApiKeySummary {
  created_at: string;
  expires_at?: string | null;
  id: string;
  is_active: boolean;
  key_prefix: string;
  name: string;
  replaced_by_id?: string | null;
  revoked_at?: string | null;
  role: string;
  tenant_id: string;
}

export interface AttachmentSchema {
  extension?: string | null;
  filename: string;
  id: string;
  is_suspicious?: boolean;
  magic_bytes?: string | null;
  mime_type: string;
  sha256: string;
  size: number;
}

export interface AuditLogEntrySchema {
  action: string;
  actor_id: string;
  actor_role: string;
  actor_type: string;
  created_at: string;
  details: Record<string, unknown>;
  id: string;
  ip_address?: string | null;
  request_id?: string | null;
  resource_id: string;
  resource_type: string;
  tenant_id: string;
}

export interface AuditLogListResponse {
  items: Array<AuditLogEntrySchema>;
  total: number;
}

export interface AuthResultSchema {
  details?: Record<string, unknown> | null;
  id: string;
  protocol: string;
  result: string;
}

export interface Body_create_investigation_api_v1_investigations_post {
  file: string;
}

export interface ConnectorCreateRequest {
  config?: Record<string, unknown>;
  connector_type: "phishing_intake" | "m365" | "gmail" | "imap";
  credentials?: Record<string, unknown>;
  enabled?: boolean;
  name: string;
  read_only?: boolean;
}

export interface ConnectorListResponse {
  items: Array<ConnectorResponse>;
  limit: number;
  skip: number;
  total: number;
}

export interface ConnectorResponse {
  config: Record<string, unknown>;
  connector_type: string;
  consecutive_failures?: number;
  created_at: string;
  credentials_masked: Record<string, unknown>;
  enabled: boolean;
  health_status: string;
  id: string;
  last_error?: string | null;
  last_sync_at?: string | null;
  name: string;
  read_only: boolean;
  sync_cursor?: string | null;
  tenant_id: string;
  updated_at: string;
}

export interface ConnectorSubscriptionRequest {
  notification_url: string;
  ttl_minutes?: number;
}

export interface ConnectorSubscriptionResponse {
  connector_id: string;
  expiration_date_time: string;
  subscription_id: string;
}

export interface ConnectorSyncResponse {
  connector_id: string;
  connector_type: string;
  duplicates: number;
  fetched: number;
  health_status: string;
  ingested: number;
  skipped_errors: number;
  sync_cursor?: string | null;
}

export interface ConnectorTestResponse {
  connector_id: string;
  detail: string;
  health_status: string;
  ok: boolean;
}

export interface ConnectorUpdateRequest {
  config?: Record<string, unknown> | null;
  credentials?: Record<string, unknown> | null;
  enabled?: boolean | null;
  name?: string | null;
  read_only?: boolean | null;
}

export interface DeliveryLogListResponse {
  items: Array<DeliveryLogResponse>;
  limit: number;
  skip: number;
  total: number;
}

export interface DeliveryLogResponse {
  attempt_count: number;
  created_at: string;
  delivered_at?: string | null;
  error_summary?: string | null;
  event_type: string;
  external_reference?: string | null;
  http_status?: number | null;
  id: string;
  integration_id: string;
  investigation_id?: string | null;
  payload_digest?: string | null;
  status: string;
  tenant_id: string;
}

export interface EmailArtifactSchema {
  attachments?: Array<AttachmentSchema>;
  file_size: number;
  filename: string;
  headers?: Array<EmailHeaderSchema>;
  html_body?: string | null;
  id: string;
  mime_type: string;
  plain_body?: string | null;
  sha256: string;
}

export interface EmailHeaderSchema {
  id: string;
  name: string;
  value: string;
}

export interface EvidenceSchema {
  created_at: string;
  description: string;
  id: string;
  metadata_json?: Record<string, unknown>;
  source: string;
  type: string;
  value: string;
}

export interface FeedbackCreateRequest {
  label: "correct" | "false_positive" | "false_negative";
  reason?: string | null;
}

export interface FeedbackListResponse {
  items: Array<FeedbackResponse>;
  limit: number;
  skip: number;
  summary: Record<string, number>;
  total: number;
}

export interface FeedbackResponse {
  actor_name: string;
  created_at: string;
  id: string;
  investigation_id: string;
  label: string;
  model_version?: string | null;
  reason?: string | null;
  risk_score_at_feedback: number;
  score_version: string;
  tenant_id: string;
  updated_at: string;
  user_id?: string | null;
  verdict_at_feedback: string;
}

export interface FindingSchema {
  category: string;
  confidence: string;
  created_at: string;
  description: string;
  evidence_refs?: Array<string>;
  id: string;
  points: number;
  rule_id?: string | null;
  severity: string;
  source: string;
  title: string;
}

export interface HTTPValidationError {
  detail?: Array<ValidationError>;
}

export interface IndicatorSchema {
  id: string;
  is_private?: boolean;
  normalized_value: string;
  raw_value: string;
  reputation_score: number;
  threat_verdict: string;
  type: string;
}

export interface InvestigationDeleteResponse {
  deleted_artifacts: number;
  external_id: string;
  investigation_id: string;
  status?: string;
}

export interface InvestigationDetailResponse {
  ai_audits?: Array<AIAuditSchema>;
  analysis_stages?: Array<AnalysisStageSchema>;
  analysis_warnings?: Array<string>;
  artifacts?: Array<EmailArtifactSchema>;
  attempt_count?: number;
  auth_results?: Array<AuthResultSchema>;
  completed_at?: string | null;
  confidence: number;
  confidence_level?: string;
  created_at: string;
  dlq_at?: string | null;
  error_class?: string | null;
  error_message?: string | null;
  evidence?: Array<EvidenceSchema>;
  external_id: string;
  findings?: Array<FindingSchema>;
  hops?: Array<ReceivedHopSchema>;
  id: string;
  indicators?: Array<IndicatorSchema>;
  job_id?: string | null;
  max_attempts?: number;
  queued_at?: string | null;
  request_id?: string | null;
  risk_score: number;
  score_breakdown?: Record<string, number>;
  score_version?: string;
  sender?: string | null;
  started_at?: string | null;
  status: string;
  subject?: string | null;
  summary?: string | null;
  timeline?: Array<TimelineEventSchema>;
  updated_at: string;
  verdict: string;
}

export interface InvestigationListResponse {
  items: Array<InvestigationResponse>;
  total: number;
}

export interface InvestigationResponse {
  analysis_warnings?: Array<string>;
  attempt_count?: number;
  completed_at?: string | null;
  confidence: number;
  confidence_level?: string;
  created_at: string;
  dlq_at?: string | null;
  error_class?: string | null;
  error_message?: string | null;
  external_id: string;
  id: string;
  job_id?: string | null;
  max_attempts?: number;
  queued_at?: string | null;
  request_id?: string | null;
  risk_score: number;
  score_breakdown?: Record<string, number>;
  score_version?: string;
  sender?: string | null;
  started_at?: string | null;
  status: string;
  subject?: string | null;
  summary?: string | null;
  updated_at: string;
  verdict: string;
}

export interface KeyRotationResponse {
  key_version: number;
  rotated_connectors: number;
}

export interface LoginRequest {
  email: string;
  password: string;
  tenant_slug?: string;
  totp_code?: string | null;
}

export interface LogoutRequest {
  refresh_token?: string | null;
}

export interface MeResponse {
  actor_type: string;
  is_authenticated: boolean;
  key_id?: string | null;
  key_name: string;
  permissions: Array<string>;
  role: string;
  tenant_id: string;
  user_id?: string | null;
}

export interface OidcLoginResponse {
  authorization_url: string;
  state: string;
}

export interface OutboundDispatchRequest {
  ignore_rules?: boolean;
  integration_id?: string | null;
}

export interface OutboundDispatchResponse {
  delivered: number;
  deliveries: Array<DeliveryLogResponse>;
  dispatched: number;
  failed: number;
  investigation_id: string;
}

export interface OutboundIntegrationCreateRequest {
  config?: Record<string, unknown>;
  credentials?: Record<string, unknown>;
  enabled?: boolean;
  integration_type: "slack" | "teams" | "webhook" | "jira" | "servicenow";
  name: string;
  rules?: Record<string, unknown>;
}

export interface OutboundIntegrationListResponse {
  items: Array<OutboundIntegrationResponse>;
  limit: number;
  skip: number;
  total: number;
}

export interface OutboundIntegrationResponse {
  config: Record<string, unknown>;
  created_at: string;
  credentials_masked: Record<string, unknown>;
  enabled: boolean;
  health_status: string;
  id: string;
  integration_type: string;
  last_delivery_at?: string | null;
  last_error?: string | null;
  name: string;
  rules: Record<string, unknown>;
  tenant_id: string;
  updated_at: string;
}

export interface OutboundIntegrationUpdateRequest {
  config?: Record<string, unknown> | null;
  credentials?: Record<string, unknown> | null;
  enabled?: boolean | null;
  name?: string | null;
  rules?: Record<string, unknown> | null;
}

export interface ReceivedHopSchema {
  by_host?: string | null;
  from_host?: string | null;
  hop_number: number;
  id: string;
  ip_address?: string | null;
  timestamp?: string | null;
}

export interface RefreshRequest {
  refresh_token?: string | null;
}

export interface ReportPhishingResponse {
  acknowledgment: SafeAcknowledgment;
  content_sha256: string;
  duplicate: boolean;
  external_id: string;
  internet_message_id?: string | null;
  investigation_id: string;
  source_type: string;
  status: string;
}

export interface RetentionPurgeResponse {
  cutoff?: string | null;
  deleted_artifacts: number;
  deleted_investigations: number;
  status?: string;
}

export interface SafeAcknowledgment {
  body: string;
  recipient?: string | null;
  subject: string;
}

export interface TenantOffboardResponse {
  deleted_artifacts: number;
  deleted_investigations: number;
  status?: string;
  tenant_id: string;
}

export interface TenantSettingsResponse {
  allow_third_party_ai?: boolean;
  created_at: string;
  effective_store_raw_email: boolean;
  global_store_raw_email: boolean;
  id: string;
  is_active: boolean;
  name: string;
  retention_days?: number | null;
  slug: string;
  store_raw_email: boolean;
  updated_at: string;
}

export interface TenantSettingsUpdateRequest {
  allow_third_party_ai?: boolean | null;
  retention_days?: number | null;
  store_raw_email?: boolean | null;
}

export interface TimelineEventSchema {
  description: string;
  event_type: string;
  id: string;
  source: string;
  time_kind: string;
  timestamp?: string | null;
  title: string;
}

export interface TokenSessionResponse {
  access_token: string;
  expires_in: number;
  refresh_token: string;
  role: string;
  tenant_id: string;
  token_type?: string;
  user: UserSummary;
}

export interface TotpEnrollResponse {
  otpauth_uri: string;
  secret: string;
}

export interface TotpStatusResponse {
  totp_enabled: boolean;
}

export interface TotpVerifyRequest {
  code: string;
}

export interface UserCreateRequest {
  display_name: string;
  email: string;
  password?: string | null;
  role?: "viewer" | "analyst" | "admin" | "owner";
}

export interface UserListResponse {
  items: Array<UserSummary>;
  total: number;
}

export interface UserRoleUpdateRequest {
  role: "viewer" | "analyst" | "admin" | "owner";
}

export interface UserSummary {
  created_at: string;
  display_name: string;
  email: string;
  id: string;
  is_active: boolean;
  role: string;
  tenant_id: string;
  totp_enabled: boolean;
}

export interface ValidationError {
  ctx?: Record<string, unknown>;
  input?: unknown;
  loc: Array<string | number>;
  msg: string;
  type: string;
}
