import type { InvestigationDetail } from '../api/types';
import { defangObservable, type ObservableKind } from '../utils/security';

export type IndicatorVerdict = 'malicious' | 'phishing' | 'suspicious' | 'benign' | 'unknown';

export interface LinkedInvestigationRef {
  id: string;
  externalId: string;
  subject: string;
  createdAt: string;
  verdict: string;
}

export interface AggregatedIndicator {
  key: string;
  type: string;
  value: string;
  kind: ObservableKind;
  threatVerdict: IndicatorVerdict;
  source: string;
  maxConfidencePct: number;
  firstSeen: string;
  lastSeen: string;
  occurrences: number;
  linkedInvestigations: LinkedInvestigationRef[];
}

const VERDICT_RANK: Record<IndicatorVerdict, number> = {
  malicious: 5,
  phishing: 4,
  suspicious: 3,
  benign: 2,
  unknown: 1,
};

export function observableKindForIndicatorType(type: string): ObservableKind {
  const upper = type.toUpperCase().trim();
  if (upper === 'URL' || upper === 'URI') return 'url';
  if (upper === 'IP' || upper === 'IPV4' || upper === 'IPV6') return 'ip';
  if (upper === 'DOMAIN' || upper === 'HOST' || upper === 'HOSTNAME') return 'domain';
  if (upper === 'EMAIL' || upper === 'MAIL' || upper === 'SENDER') return 'email';
  if (upper.includes('HASH') || upper === 'SHA256' || upper === 'SHA1' || upper === 'MD5') return 'hash';
  return 'auto';
}

export function normalizeIndicatorVerdict(raw?: string | null): IndicatorVerdict {
  const v = (raw || 'unknown').toLowerCase().trim();
  if (v === 'malicious') return 'malicious';
  if (v === 'phishing') return 'phishing';
  if (v === 'suspicious' || v === 'spam') return 'suspicious';
  if (v === 'benign' || v === 'safe') return 'benign';
  return 'unknown';
}

function normalizeObservableKey(type: string, value: string): string {
  const cleanType = (type || 'UNKNOWN').toUpperCase().trim();
  const trimmed = (value || '').trim();
  const kind = observableKindForIndicatorType(cleanType);
  // Preserve path casing for URLs while normalizing scheme + host; lowercase domains/emails/IPs/hashes.
  if (kind === 'url') {
    try {
      const parsed = new URL(trimmed);
      return `${cleanType}:${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}${parsed.pathname}${parsed.search}`;
    } catch {
      return `${cleanType}:${trimmed}`;
    }
  }
  return `${cleanType}:${trimmed.toLowerCase()}`;
}

function confidenceToPct(raw?: number): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw)) return 0;
  return raw <= 1 ? Math.round(raw * 100) : Math.min(100, Math.round(raw));
}

export function aggregateIndicatorsFromDetails(details: InvestigationDetail[]): AggregatedIndicator[] {
  const grouped = new Map<string, AggregatedIndicator>();
  const linkedSets = new Map<string, Set<string>>();

  for (const detail of details) {
    const indicators = detail.artifact?.indicators || [];

    for (const ind of indicators) {
      if (!ind.value) continue;
      const cleanType = (ind.type || 'UNKNOWN').toUpperCase().trim();
      const key = normalizeObservableKey(cleanType, ind.value);
      const kind = observableKindForIndicatorType(cleanType);
      const verdict = normalizeIndicatorVerdict(ind.threatVerdict);
      const confidencePct = confidenceToPct(ind.confidence);
      const source =
        ind.source && ind.source !== ind.threatVerdict ? ind.source : 'Rule engine';
      const seenAt = ind.firstSeen || detail.createdAt;

      const existing = grouped.get(key);
      if (!existing) {
        const refSet = new Set<string>([detail.id]);
        linkedSets.set(key, refSet);
        grouped.set(key, {
          key,
          type: cleanType,
          value: ind.value.trim(),
          kind,
          threatVerdict: verdict,
          source,
          maxConfidencePct: confidencePct,
          firstSeen: seenAt,
          lastSeen: seenAt,
          occurrences: 1,
          linkedInvestigations: [
            {
              id: detail.id,
              externalId: detail.externalId,
              subject: detail.subject,
              createdAt: detail.createdAt,
              verdict: detail.verdict,
            },
          ],
        });
      } else {
        existing.occurrences += 1;
        if (VERDICT_RANK[verdict] > VERDICT_RANK[existing.threatVerdict]) {
          existing.threatVerdict = verdict;
        }
        if (confidencePct > existing.maxConfidencePct) {
          existing.maxConfidencePct = confidencePct;
        }
        if (source !== 'Rule engine' && existing.source === 'Rule engine') {
          existing.source = source;
        }
        if (seenAt < existing.firstSeen) {
          existing.firstSeen = seenAt;
        }
        if (seenAt > existing.lastSeen) {
          existing.lastSeen = seenAt;
        }
        const refSet = linkedSets.get(key);
        if (refSet && !refSet.has(detail.id)) {
          refSet.add(detail.id);
          existing.linkedInvestigations.push({
            id: detail.id,
            externalId: detail.externalId,
            subject: detail.subject,
            createdAt: detail.createdAt,
            verdict: detail.verdict,
          });
        }
      }
    }
  }

  return Array.from(grouped.values())
    .map((entry) => ({
      ...entry,
      linkedInvestigations: [...entry.linkedInvestigations].sort(
        (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
      ),
    }))
    .sort((a, b) => {
      const linkDiff = b.linkedInvestigations.length - a.linkedInvestigations.length;
      if (linkDiff !== 0) return linkDiff;
      const verdictDiff = VERDICT_RANK[b.threatVerdict] - VERDICT_RANK[a.threatVerdict];
      if (verdictDiff !== 0) return verdictDiff;
      return new Date(b.lastSeen).getTime() - new Date(a.lastSeen).getTime();
    });
}

function escapeCsvCell(raw: string): string {
  const safePrefix = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safePrefix.replace(/"/g, '""')}"`;
}

export function buildIndicatorsCsv(items: AggregatedIndicator[]): string {
  const header = [
    'Type',
    'DefangedValue',
    'Verdict',
    'Source',
    'MaxConfidencePct',
    'LinkedInvestigationCount',
    'LinkedInvestigationIds',
    'LastSeen',
  ];
  const rows = items.map((item) => [
    escapeCsvCell(item.type),
    escapeCsvCell(defangObservable(item.value, item.kind)),
    escapeCsvCell(item.threatVerdict.toUpperCase()),
    escapeCsvCell(item.source),
    String(item.maxConfidencePct),
    String(item.linkedInvestigations.length),
    escapeCsvCell(item.linkedInvestigations.map((inv) => inv.externalId).join('; ')),
    escapeCsvCell(item.lastSeen),
  ]);
  return [header.join(','), ...rows.map((r) => r.join(','))].join('\n');
}
