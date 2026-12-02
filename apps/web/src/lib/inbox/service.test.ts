import { mapBackendVerdictToCategory, transformInvestigationToInboxEmail, getInboxDataset } from './service';

describe('Inbox Service & Mapping Logic', () => {
  describe('mapBackendVerdictToCategory', () => {
    it('maps benign to Safe with accurate backend verdict', () => {
      const res = mapBackendVerdictToCategory('benign', 'Quarterly Review');
      expect(res.displayCategory).toBe('Safe');
      expect(res.backendVerdict).toBe('benign');
    });

    it('maps malicious to Malicious', () => {
      const res = mapBackendVerdictToCategory('malicious', 'Invoice attached');
      expect(res.displayCategory).toBe('Malicious');
      expect(res.backendVerdict).toBe('malicious');
    });

    it('maps phishing to Phishing', () => {
      const res = mapBackendVerdictToCategory('phishing', 'Confirm account credentials');
      expect(res.displayCategory).toBe('Phishing');
      expect(res.backendVerdict).toBe('phishing');
    });

    it('maps suspicious to Suspicious by default', () => {
      const res = mapBackendVerdictToCategory('suspicious', 'Contract details');
      expect(res.displayCategory).toBe('Suspicious');
      expect(res.backendVerdict).toBe('suspicious');
    });

    it('identifies Spam when suspicious with marketing or promotional signals', () => {
      const res = mapBackendVerdictToCategory('suspicious', 'Exclusive Discount Promo Today Only');
      expect(res.displayCategory).toBe('Spam');
      expect(res.backendVerdict).toBe('suspicious');
    });
  });

  describe('transformInvestigationToInboxEmail', () => {
    it('accurately transforms raw investigation to InboxEmail', () => {
      const rawInvestigation = {
        id: 'inv-test-99',
        external_id: 'EXT-99',
        subject: 'Payroll confirmation required',
        sender: 'hr-support@company-external.org',
        verdict: 'phishing',
        risk_score: 88,
        confidence_level: 'HIGH',
        summary: 'Targeted spear phishing attempting to capture SSO credentials',
        created_at: '2026-10-10T12:00:00Z',
        findings: [
          {
            id: 'F-1',
            title: 'Suspicious credential link',
            severity: 'HIGH',
            points: 25,
            description: 'Link directs to unverified domain',
          },
        ],
        artifacts: [
          {
            subject: 'Payroll confirmation required',
            from: 'hr-support@company-external.org',
            plain_body: 'Please verify your credentials immediately at the link below.',
            attachments: [],
          },
        ],
      };

      const email = transformInvestigationToInboxEmail(rawInvestigation);

      expect(email.id).toBe('inv-test-99');
      expect(email.investigationId).toBe('inv-test-99');
      expect(email.subject).toBe('Payroll confirmation required');
      expect(email.senderAddress).toBe('hr-support@company-external.org');
      expect(email.displayCategory).toBe('Phishing');
      expect(email.backendVerdict).toBe('phishing');
      expect(email.riskScore).toBe(88);
      expect(email.confidence).toBe('HIGH');
      expect(email.isRead).toBe(false);
      expect(email.signals.length).toBe(1);
      expect(email.signals[0].ruleId).toBe('F-1');
    });
  });

  describe('getInboxDataset', () => {
    it('returns high-craft demo emails when no live investigations are provided', () => {
      const result = getInboxDataset([]);
      expect(result.emails.length).toBeGreaterThan(0);
      expect(result.isUsingDemo).toBe(true);
      expect(result.categoryCounts.All).toBeGreaterThan(0);
      expect(result.categoryCounts.Safe).toBeGreaterThanOrEqual(1);
      expect(result.categoryCounts.Malicious).toBeGreaterThanOrEqual(1);
      expect(result.categoryCounts.Phishing).toBeGreaterThanOrEqual(1);
      expect(result.categoryCounts.Spam).toBeGreaterThanOrEqual(1);
      expect(result.categoryCounts.Suspicious).toBeGreaterThanOrEqual(1);
    });

    it('transforms live investigations when present', () => {
      const mockLive = [
        {
          id: 'live-1',
          external_id: 'EXT-LIVE-1',
          subject: 'Live test artifact',
          sender: 'tester@security.org',
          verdict: 'malicious',
          risk_score: 95,
          confidence_level: 'HIGH',
          summary: 'Critical payload',
          created_at: new Date().toISOString(),
        },
      ];

      const result = getInboxDataset(mockLive);
      expect(result.isUsingDemo).toBe(false);
      expect(result.emails[0].id).toBe('live-1');
      expect(result.emails[0].subject).toBe('Live test artifact');
      expect(result.emails[0].displayCategory).toBe('Malicious');
      expect(result.emails[0].backendVerdict).toBe('malicious');
    });
  });
});
