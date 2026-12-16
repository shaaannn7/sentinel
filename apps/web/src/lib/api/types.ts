/**
 * Shared TypeScript types for SENTINEL Web Console.
 * OpenAPI DTOs are re-exported from ./generated (auto-generated from FastAPI).
 */

export * from './generated';
import type {
  AIAuditSchema,
  AnalysisStageSchema,
  EvidenceSchema,
  FindingSchema,
  TimelineEventSchema,
} from './generated';

export type Verdict = 'benign' | 'suspicious' | 'phishing' | 'malicious' | 'unknown';
export type InvestigationStatus = 'queued' | 'pending' | 'processing' | 'completed' | 'failed';
export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface EnrichedIndicatorResult {
  indicator: string;
  indicator_type: string;
  verdict: string;
  confidence: number;
  source: string;
  first_seen: string;
  last_seen: string;
  tags: string[];
  categories: string[];
  references: string[];
}

export interface Indicator {
  id: string;
  type: string;
  value: string;
  confidence: number;
  tags: string[];
  source: string;
  firstSeen: string;
  lastSeen: string;
  threatVerdict?: string;
  isPrivate?: boolean;
  threatIntel?: ThreatIntelMatch;
}

export interface ThreatIntelMatch {
  source: string;
  malicious: boolean;
  categories: string[];
  confidence: number;
  details: Record<string, unknown>;
}

export interface AuthResult {
  domain: string;
  protocol?: string;
  rawResult?: string;
  spf: AuthCheckResult;
  dkim: AuthCheckResult;
  dmarc: AuthCheckResult;
  overall: 'pass' | 'fail' | 'none';
}

export interface AuthCheckResult {
  result: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'temperror' | 'permerror';
  details: string;
  aligned: boolean;
}

export interface ReceivedHop {
  index: number;
  from: string;
  by: string;
  via: string;
  with: string;
  id: string;
  for: string;
  ipAddress?: string;
  timestamp: string;
  delayMs?: number;
  geo?: GeoInfo;
  asn?: AsnInfo;
}

export interface GeoInfo {
  country: string;
  countryCode: string;
  city: string;
  latitude: number;
  longitude: number;
  isp: string;
  org: string;
}

export interface AsnInfo {
  number: number;
  name: string;
  route: string;
  domain: string;
  type: string;
}

export interface EmailHeader {
  name: string;
  value: string;
}

export interface Attachment {
  id: string;
  filename: string;
  contentType: string;
  size: number;
  sha256: string;
  magicBytes: string;
  isSuspicious: boolean;
  suspiciousReasons: string[];
  extractedPath?: string;
}

export interface EmailArtifact {
  id: string;
  messageId: string;
  subject: string;
  from: string;
  to: string[];
  cc: string[];
  bcc: string[];
  replyTo: string[];
  date: string;
  headers: EmailHeader[];
  textBody?: string;
  htmlBody?: string;
  attachments: Attachment[];
  indicators: Indicator[];
  authResults: AuthResult[];
  receivedHops: ReceivedHop[];
}

export interface InvestigationSummary {
  id: string;
  externalId: string;
  status: InvestigationStatus;
  subject: string;
  sender: string;
  verdict: Verdict;
  riskScore: number;
  confidence: number;
  confidenceLevel: string;
  summary: string;
  scoreBreakdown: Record<string, number>;
  scoreVersion?: string;
  analysisWarnings: string[];
  requestId?: string | null;
  queuedAt?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
  artifactFilename?: string;
  artifactFileSize?: number;
  artifactSha256?: string;
  createdAt: string;
  updatedAt: string;
}

export interface InvestigationDetail extends InvestigationSummary {
  artifact: EmailArtifact;
  findings: FindingSchema[];
  evidence: EvidenceSchema[];
  timeline: TimelineEventSchema[];
  analysisStages: AnalysisStageSchema[];
  aiAudits: AIAuditSchema[];
}

export interface InvestigationListParams {
  page?: number;
  pageSize?: number;
  verdict?: string;
  status?: string;
  minScore?: number;
  maxScore?: number;
  mailbox?: string;
  startDate?: string;
  endDate?: string;
  sortBy?: 'created_at' | 'risk_score' | 'verdict' | 'status';
  sortOrder?: 'asc' | 'desc';
}

export interface InvestigationListResponse {
  investigations: InvestigationSummary[];
  total: number;
  page: number;
  pageSize: number;
}

export interface HealthResponse {
  status: 'healthy' | 'degraded' | 'unhealthy';
  version?: string;
  uptime?: number;
  timestamp?: string;
  checks?: Record<string, { status: string; latencyMs?: number }>;
}

export interface ReadyResponse {
  status?: string;
  ready: boolean;
  db?: string;
  redis?: string;
  migrations?: string;
  queue?: {
    mode: string;
    queued: number;
    failed: number;
  };
  checks: Record<string, boolean | string>;
}

export interface UploadResponse {
  investigationId: string;
  externalId: string;
  status: InvestigationStatus;
  message: string;
}

export interface BrainStatus {
  version: string;
  architecture: string;
  model_loaded: boolean;
  model_sha256?: string;
  feature_schema?: string;
  metrics: {
    accuracy: number;
    macro_f1: number;
    n_train: number;
    n_test: number;
    n_features: number;
    trained_at: string;
    per_class: Record<string, { precision: number; recall: number; f1: number }>;
  };
  ensemble_weights: {
    ml_classifier: number;
    deterministic_rules: number;
    threat_memory: number;
  };
  thresholds: Record<string, number>;
  memory: {
    total_records: number;
    threat_senders: number;
    threat_domains: number;
    threat_url_patterns: number;
    confirmed_safe: number;
    confirmed_threat: number;
    created_at: string;
  };
}

export interface BrainExplanation {
  investigation_id: string;
  verdict: string;
  risk_score: number;
  confidence: string;
  ml_label: string;
  ml_confidence: number;
  narrative: string;
  top_features: Array<{
    name: string;
    value: number;
    importance: number;
    direction: string;
    description: string;
  }>;
  top_rules: Array<{
    rule_id: string;
    signal_type: string;
    severity: string;
    points: number;
    description: string;
  }>;
  raw_proba: Record<string, number>;
}

export interface BrainDriftResponse {
  window: number;
  sample_count: number;
  mean_risk_score?: number;
  psi?: number;
  drift_detected?: boolean;
  feedback_disagreement_rate?: number;
  feedback_total?: number;
  alerts?: string[];
  [key: string]: unknown;
}

export interface QueueStatusResponse {
  mode: 'inline' | 'redis' | string;
  queue_name: string;
  tenant_queued: number;
  tenant_active: number;
  global_failed_registry: number;
  circuit_breakers?: Record<
    string,
    {
      state?: string;
      failure_count?: number;
      [key: string]: unknown;
    }
  >;
}
