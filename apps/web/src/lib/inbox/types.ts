export type ThreatCategory = 'Safe' | 'Suspicious' | 'Spam' | 'Phishing' | 'Malicious';

export type BackendVerdict = 'benign' | 'suspicious' | 'phishing' | 'malicious' | 'unknown';

export interface EmailAttachment {
  filename: string;
  size: number;
  mimeType: string;
  isSuspicious: boolean;
  sha256?: string;
}

export interface EmailAuthSummary {
  spf: 'pass' | 'fail' | 'neutral' | 'none';
  dkim: 'pass' | 'fail' | 'neutral' | 'none';
  dmarc: 'pass' | 'fail' | 'neutral' | 'none';
}

export interface ThreatSignal {
  ruleId: string;
  title: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  points: number;
  description: string;
}

export interface InboxEmail {
  id: string;
  investigationId?: string;
  subject: string;
  senderName: string;
  senderAddress: string;
  recipient: string;
  date: string;
  preview: string;
  bodyText: string;
  bodyHtml?: string;
  displayCategory: ThreatCategory;
  backendVerdict: BackendVerdict;
  riskScore: number;
  confidence: 'LOW' | 'MEDIUM' | 'HIGH';
  isRead: boolean;
  isStarred: boolean;
  hasAttachments: boolean;
  attachments: EmailAttachment[];
  authSummary: EmailAuthSummary;
  signals: ThreatSignal[];
  isDemo: boolean;
  externalId?: string;
}

export interface InboxFilterState {
  category: ThreatCategory | 'All';
  searchQuery: string;
  sortBy: 'date-desc' | 'date-asc' | 'risk-desc' | 'risk-asc';
  unreadOnly: boolean;
  hasAttachmentOnly: boolean;
}
