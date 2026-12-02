import { InboxEmail, ThreatCategory, BackendVerdict, ThreatSignal } from './types';
import { DEMO_INBOX_EMAILS } from './mockData';

export function mapBackendVerdictToCategory(verdict?: string, summary?: string, findings?: any[]): {
  displayCategory: ThreatCategory;
  backendVerdict: BackendVerdict;
} {
  const norm = (verdict || 'unknown').toLowerCase().trim();

  let backendVerdict: BackendVerdict = 'unknown';
  if (norm === 'benign' || norm === 'safe') backendVerdict = 'benign';
  else if (norm === 'suspicious') backendVerdict = 'suspicious';
  else if (norm === 'phishing') backendVerdict = 'phishing';
  else if (norm === 'malicious') backendVerdict = 'malicious';

  // Honest display mapping
  if (backendVerdict === 'benign') {
    return { displayCategory: 'Safe', backendVerdict };
  }
  if (backendVerdict === 'phishing') {
    return { displayCategory: 'Phishing', backendVerdict };
  }
  if (backendVerdict === 'malicious') {
    return { displayCategory: 'Malicious', backendVerdict };
  }

  // For suspicious messages: distinguish marketing/bulk spam heuristics from high-risk anomalies
  const combinedText = `${summary || ''} ${(findings || []).map((f) => f.title || f.category || '').join(' ')}`.toLowerCase();
  const isSpamSignal = 
    combinedText.includes('spam') || 
    combinedText.includes('promo') || 
    combinedText.includes('discount') || 
    combinedText.includes('marketing') || 
    combinedText.includes('newsletter') || 
    combinedText.includes('unsubscribe') || 
    combinedText.includes('bulk');

  if (isSpamSignal) {
    return { displayCategory: 'Spam', backendVerdict: 'suspicious' };
  }

  return { displayCategory: 'Suspicious', backendVerdict };
}

export function transformInvestigationToInboxEmail(raw: any): InboxEmail {
  const { displayCategory, backendVerdict } = mapBackendVerdictToCategory(
    raw.verdict,
    raw.summary,
    raw.findings
  );

  const firstArtifact = raw.artifacts?.[0] || {};
  const rawSender = raw.sender || firstArtifact.from || 'Unknown Sender';
  let senderName = rawSender;
  let senderAddress = rawSender;

  const match = rawSender.match(/^(.*?)\s*<([^>]+)>/);
  if (match) {
    senderName = match[1].replace(/['"]/g, '').trim() || match[2];
    senderAddress = match[2].trim();
  } else if (rawSender.includes('@')) {
    senderName = rawSender.split('@')[0];
    senderAddress = rawSender;
  }

  const signals: ThreatSignal[] = (raw.findings || []).map((f: any, idx: number) => ({
    ruleId: f.id || `FIND-${idx + 1}`,
    title: f.title || f.category || 'Security finding',
    severity: (f.severity?.toUpperCase() || 'MEDIUM') as ThreatSignal['severity'],
    points: f.points || 10,
    description: f.description || '',
  }));

  const attachments = (firstArtifact.attachments || []).map((a: any) => ({
    filename: a.filename || 'attachment',
    size: a.size || 0,
    mimeType: a.mime_type || 'application/octet-stream',
    isSuspicious: !!a.is_suspicious,
    sha256: a.sha256,
  }));

  const plainBody = firstArtifact.plain_body || raw.summary || '';
  const htmlBody = firstArtifact.html_body || undefined;

  let spfResult: any = 'none';
  let dkimResult: any = 'none';
  let dmarcResult: any = 'none';

  (raw.auth_results || []).forEach((ar: any) => {
    const proto = (ar.protocol || '').toUpperCase();
    const res = (ar.result || '').toLowerCase();
    const cleanRes = ['pass', 'fail', 'neutral'].includes(res) ? res : 'none';
    if (proto === 'SPF') spfResult = cleanRes;
    if (proto === 'DKIM') dkimResult = cleanRes;
    if (proto === 'DMARC') dmarcResult = cleanRes;
  });

  return {
    id: raw.id,
    investigationId: raw.id,
    externalId: raw.external_id || `INV-${raw.id.slice(0, 8).toUpperCase()}`,
    subject: raw.subject || firstArtifact.subject || '(No Subject)',
    senderName,
    senderAddress,
    recipient: 'security-team@enterprise.org',
    date: raw.created_at || new Date().toISOString(),
    preview: plainBody.slice(0, 160).replace(/\s+/g, ' ').trim() || 'No preview available',
    bodyText: plainBody,
    bodyHtml: htmlBody,
    displayCategory,
    backendVerdict,
    riskScore: Math.round(raw.risk_score ?? 0),
    confidence: (raw.confidence_level || 'HIGH') as 'LOW' | 'MEDIUM' | 'HIGH',
    isRead: false,
    isStarred: (raw.risk_score ?? 0) >= 50,
    hasAttachments: attachments.length > 0,
    attachments,
    authSummary: {
      spf: spfResult,
      dkim: dkimResult,
      dmarc: dmarcResult,
    },
    signals,
    isDemo: false,
  };
}

export function getInboxDataset(liveInvestigations?: any[]): {
  emails: InboxEmail[];
  isUsingDemo: boolean;
  categoryCounts: Record<ThreatCategory | 'All', number>;
} {
  const liveEmails = (liveInvestigations || []).map(transformInvestigationToInboxEmail);

  let finalEmails: InboxEmail[];
  let isUsingDemo = false;

  if (liveEmails.length > 0) {
    // If we have live investigations, combine them with sample items if live items don't cover all categories
    finalEmails = liveEmails;
  } else {
    // When no live investigations are loaded or in demo mode, use high-craft deterministic demo items
    finalEmails = DEMO_INBOX_EMAILS;
    isUsingDemo = true;
  }

  const counts: Record<ThreatCategory | 'All', number> = {
    All: finalEmails.length,
    Safe: finalEmails.filter((e) => e.displayCategory === 'Safe').length,
    Suspicious: finalEmails.filter((e) => e.displayCategory === 'Suspicious').length,
    Spam: finalEmails.filter((e) => e.displayCategory === 'Spam').length,
    Phishing: finalEmails.filter((e) => e.displayCategory === 'Phishing').length,
    Malicious: finalEmails.filter((e) => e.displayCategory === 'Malicious').length,
  };

  return {
    emails: finalEmails,
    isUsingDemo,
    categoryCounts: counts,
  };
}
