import { InboxEmail } from './types';

export const DEMO_INBOX_EMAILS: InboxEmail[] = [
  {
    id: 'demo-mail-001',
    investigationId: 'demo-inv-001',
    externalId: 'INV-PHISH-01',
    subject: 'URGENT: Microsoft 365 Security Alert — Password Expiration Notice and Credential Re-verification Required',
    senderName: 'Microsoft 365 Security Team',
    senderAddress: 'security-notify@login-microsoft-verifyprompt.xyz',
    recipient: 'security-team@enterprise.org',
    date: '2026-10-10T14:22:00Z',
    preview: 'Your Microsoft 365 access password will expire in 2 hours. Click below to verify your corporate credentials and retain inbox access immediately.',
    bodyText: `Dear Employee,\n\nWe detected unusual login activity on your Microsoft 365 Enterprise account from an unrecognized IP in Moscow, Russia (185.220.101.5).\n\nYour account credentials are scheduled for revocation in 2 hours unless confirmed.\n\nPlease verify your credentials immediately at: https://login-microsoft-verifyprompt.xyz/auth/verify\n\nIf you do not confirm within 120 minutes, your mailbox will be suspended.\n\nIT Support Services\nGlobal Security Operations`,
    bodyHtml: `<div style="font-family: sans-serif; color: #1e293b; max-width: 600px; padding: 20px; border: 1px solid #e2e8f0; border-radius: 8px;">
      <h2 style="color: #dc2626; margin-top: 0;">Microsoft 365 Security Alert</h2>
      <p>We detected anomalous sign-in attempts targeting your identity from an unrecognized location.</p>
      <div style="background: #fef2f2; border-left: 4px solid #ef4444; padding: 12px; margin: 16px 0;">
        <strong>Target Account:</strong> security-team@enterprise.org<br/>
        <strong>Incident IP:</strong> 185.220.101.5 (Tor Exit Node / Bulletproof Host)<br/>
        <strong>Urgency:</strong> Access revoked in 2 hours
      </div>
      <p>Click below to re-verify your password and active multi-factor tokens:</p>
      <p style="text-align: center; margin: 24px 0;">
        <a href="https://login-microsoft-verifyprompt.xyz/auth/verify" style="background: #0284c7; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: bold; display: inline-block;">Re-Verify Credentials Now</a>
      </p>
      <p style="font-size: 12px; color: #64748b;">Notice: This is an automated corporate notification. Do not forward.</p>
    </div>`,
    displayCategory: 'Phishing',
    backendVerdict: 'phishing',
    riskScore: 88,
    confidence: 'HIGH',
    isRead: false,
    isStarred: true,
    hasAttachments: false,
    attachments: [],
    authSummary: {
      spf: 'fail',
      dkim: 'fail',
      dmarc: 'fail',
    },
    signals: [
      { ruleId: 'SND-001', title: 'Brand display name with lookalike domain', severity: 'CRITICAL', points: 30, description: 'Display name claims Microsoft while domain is login-microsoft-verifyprompt.xyz.' },
      { ruleId: 'AUTH-001', title: 'SPF & DMARC authentication failure', severity: 'HIGH', points: 25, description: 'Sending server not authorized in Microsoft SPF policy.' },
      { ruleId: 'CNT-001', title: 'Credential harvesting language detected', severity: 'HIGH', points: 20, description: 'Message contains urgent password expiration and verification commands.' },
      { ruleId: 'URL-006', title: 'Suspicious TLD and lookalike URL detected', severity: 'HIGH', points: 13, description: 'Destinations point to untrusted registrar with zero historical reputation.' },
    ],
    isDemo: true,
  },
  {
    id: 'demo-mail-002',
    investigationId: 'demo-inv-002',
    externalId: 'INV-MAL-02',
    subject: 'Overdue Vendor Remittance Invoice #ACH-9882190-OCT.pdf.exe',
    senderName: 'Accounts Payable Dept',
    senderAddress: 'remittance@fastsupplier-invoicing.ru',
    recipient: 'finance@enterprise.org',
    date: '2026-10-10T11:45:00Z',
    preview: 'Please find attached the signed remittance receipt and payment confirmation for October ledger. Kindly enable macros if requested.',
    bodyText: `Good day,\n\nPlease find the attached invoice and payment breakdown for this week's shipment.\n\nFile attached: ACH-9882190-OCT.pdf.exe (1.4 MB)\n\nNote: If prompt appears, please enable macros or run administrative rights to view embedded PDF calculations.\n\nRegards,\nAccounts Payable\nFastSupplier Global`,
    bodyHtml: `<div style="font-family: sans-serif; color: #1e293b; padding: 20px;">
      <p>Good day,</p>
      <p>Please find the attached invoice and payment breakdown for this week's shipment.</p>
      <div style="background: #f1f5f9; padding: 12px; border-radius: 6px; font-family: monospace;">
        Attachment: ACH-9882190-OCT.pdf.exe [Size: 1,428,500 bytes]
      </div>
      <p><strong>Important:</strong> If Microsoft Word/Excel prompts for macros, click Enable Content to execute the embedded balance ledger.</p>
      <p>Accounts Payable</p>
    </div>`,
    displayCategory: 'Malicious',
    backendVerdict: 'malicious',
    riskScore: 98,
    confidence: 'HIGH',
    isRead: false,
    isStarred: false,
    hasAttachments: true,
    attachments: [
      {
        filename: 'ACH-9882190-OCT.pdf.exe',
        size: 1428500,
        mimeType: 'application/x-dosexec',
        isSuspicious: true,
        sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      },
    ],
    authSummary: {
      spf: 'fail',
      dkim: 'none',
      dmarc: 'fail',
    },
    signals: [
      { ruleId: 'ATT-001', title: 'Executable binary attachment disguised as PDF', severity: 'CRITICAL', points: 45, description: 'File extension .pdf.exe indicates double-extension PE binary weaponization.' },
      { ruleId: 'CNT-007', title: 'Macro activation solicitation', severity: 'CRITICAL', points: 30, description: 'Body requests user to enable macros or administrative rights.' },
      { ruleId: 'SND-003', title: 'Untrusted foreign top-level domain (.ru)', severity: 'MEDIUM', points: 15, description: 'Sender domain registered under high-risk jurisdiction.' },
      { ruleId: 'AUTH-003', title: 'DMARC alignment failed', severity: 'MEDIUM', points: 8, description: 'Header from domain not aligned with envelope sender.' },
    ],
    isDemo: true,
  },
  {
    id: 'demo-mail-003',
    investigationId: 'demo-inv-003',
    externalId: 'INV-SAFE-03',
    subject: 'Q4 SOC Engineering Sprint Planning & Architecture Review Notes',
    senderName: 'Sarah Chen (SecOps Lead)',
    senderAddress: 'sarah.chen@enterprise.org',
    recipient: 'security-team@enterprise.org',
    date: '2026-10-10T09:15:00Z',
    preview: 'Hi team, here are the synchronized notes from our morning sprint planning session regarding threat ingestion and API rate limits.',
    bodyText: `Hi team,\n\nThanks everyone for the productive sprint planning session this morning. Here are the main action items:\n\n1. Sentinel API deployment to Kubernetes cluster.\n2. Enable strict mutual TLS between ingest workers and the Redis queue.\n3. Integrate threat memory recall boosts into SOC dashboard.\n\nSlides and ticket backlog are linked in Linear.\n\nBest,\nSarah Chen\nLead Security Engineer`,
    bodyHtml: `<div style="font-family: sans-serif; color: #1e293b; padding: 20px;">
      <p>Hi team,</p>
      <p>Thanks everyone for the productive sprint planning session this morning. Here are the main action items:</p>
      <ul>
        <li>Sentinel API deployment to Kubernetes cluster.</li>
        <li>Enable strict mutual TLS between ingest workers and the Redis queue.</li>
        <li>Integrate threat memory recall boosts into SOC dashboard.</li>
      </ul>
      <p>Slides and ticket backlog are linked in Linear.</p>
      <p>Best,<br/><strong>Sarah Chen</strong><br/>Lead Security Engineer</p>
    </div>`,
    displayCategory: 'Safe',
    backendVerdict: 'benign',
    riskScore: 2,
    confidence: 'HIGH',
    isRead: true,
    isStarred: false,
    hasAttachments: false,
    attachments: [],
    authSummary: {
      spf: 'pass',
      dkim: 'pass',
      dmarc: 'pass',
    },
    signals: [],
    isDemo: true,
  },
  {
    id: 'demo-mail-004',
    investigationId: 'demo-inv-004',
    externalId: 'INV-SUSP-04',
    subject: 'Notice: Change of Bank Details for Upcoming Contractor Invoice',
    senderName: 'Michael Vance (External Contractor)',
    senderAddress: 'michael.vance@contractor-cloudmail.com',
    recipient: 'accounts@enterprise.org',
    date: '2026-10-09T18:30:00Z',
    preview: 'Please note our corporate banking details have been updated due to an annual bank audit. Update our wire instructions for invoice #8841.',
    bodyText: `Hello Accounts Team,\n\nHope you are well. Due to our banking transition, our old Wells Fargo account has been closed.\n\nPlease route all pending and future disbursements for Invoice #8841 to our new routing number: 021000021, Account: 991204812.\n\nPlease confirm receipt of this update immediately.\n\nWarm regards,\nMichael Vance`,
    bodyHtml: `<div style="font-family: sans-serif; color: #1e293b; padding: 20px;">
      <p>Hello Accounts Team,</p>
      <p>Hope you are well. Due to our banking transition, our old Wells Fargo account has been closed.</p>
      <p>Please route all pending and future disbursements for Invoice #8841 to our new routing number: <strong>021000021</strong>, Account: <strong>991204812</strong>.</p>
      <p>Please confirm receipt of this update immediately.</p>
      <p>Warm regards,<br/>Michael Vance</p>
    </div>`,
    displayCategory: 'Suspicious',
    backendVerdict: 'suspicious',
    riskScore: 54,
    confidence: 'MEDIUM',
    isRead: true,
    isStarred: true,
    hasAttachments: false,
    attachments: [],
    authSummary: {
      spf: 'pass',
      dkim: 'neutral',
      dmarc: 'none',
    },
    signals: [
      { ruleId: 'CNT-004', title: 'Financial routing instruction modification language', severity: 'HIGH', points: 30, description: 'Email requests bank wire routing change without prior verification ticket.' },
      { ruleId: 'SND-005', title: 'Display name identity mismatch with free/relay provider', severity: 'MEDIUM', points: 15, description: 'Domain contractor-cloudmail.com registered less than 14 days ago.' },
      { ruleId: 'AUTH-004', title: 'DMARC policy absent on sending domain', severity: 'LOW', points: 9, description: 'Sending domain lacks published DMARC record.' },
    ],
    isDemo: true,
  },
  {
    id: 'demo-mail-005',
    investigationId: 'demo-inv-005',
    externalId: 'INV-SPAM-05',
    subject: '[PROMO] 75% Off Cloud Security Observability Suite for Enterprise Leads — Limited Time Offer',
    senderName: 'CloudRadar Observability Deals',
    senderAddress: 'newsletter@promo-offers.cloudradar-mailer.net',
    recipient: 'security-team@enterprise.org',
    date: '2026-10-09T14:10:00Z',
    preview: 'Supercharge your SOC with AI telemetry, log aggregation, and real-time SIEM alerts. Redeem your corporate discount code before Friday.',
    bodyText: `Unsubscribe at: https://promo-offers.cloudradar-mailer.net/opt-out\n\nCloudRadar 2026 Enterprise Edition\n\nAre you tired of expensive SIEM storage costs? CloudRadar delivers 10x compression and autonomous query optimization.\n\nRedeem code SOC2026 at checkout to save 75% on annual licenses.\n\nCloudRadar Marketing Inc., 500 Market St, Suite 400, Wilmington, DE`,
    bodyHtml: `<div style="font-family: sans-serif; color: #1e293b; padding: 20px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;">
      <span style="font-size: 11px; color: #94a3b8; text-transform: uppercase; font-weight: bold;">Promotional Broadcast</span>
      <h2 style="color: #4f46e5; margin-top: 8px;">Supercharge Your SOC With CloudRadar</h2>
      <p>Save 75% on your annual enterprise license before this quarter ends. Autonomous SIEM indexing with sub-second queries.</p>
      <p style="margin: 20px 0;">
        <a href="https://promo-offers.cloudradar-mailer.net/claim" style="background: #4f46e5; color: white; padding: 10px 20px; border-radius: 6px; text-decoration: none; font-weight: bold; display: inline-block;">Claim 75% Discount</a>
      </p>
      <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 24px 0;" />
      <p style="font-size: 11px; color: #94a3b8;">You are receiving this commercial advertisement because you opted into enterprise technology updates. <a href="https://promo-offers.cloudradar-mailer.net/opt-out">Unsubscribe here</a>.</p>
    </div>`,
    displayCategory: 'Spam',
    backendVerdict: 'suspicious',
    riskScore: 22,
    confidence: 'MEDIUM',
    isRead: true,
    isStarred: false,
    hasAttachments: false,
    attachments: [],
    authSummary: {
      spf: 'pass',
      dkim: 'pass',
      dmarc: 'pass',
    },
    signals: [
      { ruleId: 'SPM-001', title: 'Bulk commercial marketing headers detected', severity: 'LOW', points: 12, description: 'Contains List-Unsubscribe and Precedence: bulk headers.' },
      { ruleId: 'SPM-002', title: 'Promotional discount and urgency language', severity: 'LOW', points: 10, description: 'Keywords matching marketing offer and limited-time discount.' },
    ],
    isDemo: true,
  },
  {
    id: 'demo-mail-006',
    investigationId: 'demo-inv-006',
    externalId: 'INV-SAFE-06',
    subject: 'GitHub Security Advisory: Dependabot alert resolved for Next.js and axios packages',
    senderName: 'GitHub Security Notifications',
    senderAddress: 'notifications@github.com',
    recipient: 'security-team@enterprise.org',
    date: '2026-10-09T08:20:00Z',
    preview: 'Dependabot has verified that vulnerability CVE-2026-1892 has been resolved by updating dependencies in repo shaaannn7/sentinel.',
    bodyText: `GitHub Security Advisory Service\n\nRepository: shaaannn7/sentinel\nAlert: Dependabot CVE-2026-1892 resolved\n\nAll security scans have completed with zero high-severity vulnerabilities remaining in package-lock.json.\n\nView details: https://github.com/shaaannn7/sentinel/security/dependabot\n\nGitHub Support`,
    bodyHtml: `<div style="font-family: sans-serif; color: #1e293b; padding: 20px;">
      <h3 style="color: #15803d; margin-top: 0;">GitHub Dependabot Alert Resolved</h3>
      <p>Repository <code>shaaannn7/sentinel</code> has updated dependencies and resolved all pending CVE advisories.</p>
      <div style="background: #f0fdf4; border: 1px solid #bbf7d0; padding: 12px; border-radius: 6px;">
        Status: Verified Safe • Zero critical dependencies
      </div>
      <p style="font-size: 12px; color: #64748b; margin-top: 16px;">Sent by GitHub, Inc. 88 Colin P Kelly Jr St, San Francisco, CA 94107</p>
    </div>`,
    displayCategory: 'Safe',
    backendVerdict: 'benign',
    riskScore: 0,
    confidence: 'HIGH',
    isRead: true,
    isStarred: true,
    hasAttachments: false,
    attachments: [],
    authSummary: {
      spf: 'pass',
      dkim: 'pass',
      dmarc: 'pass',
    },
    signals: [],
    isDemo: true,
  },
];
