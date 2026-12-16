import React from 'react';
import type { EnrichedIndicatorResult, Indicator } from '../../../lib/api/types';
import type { ObservableKind } from '../../../lib/utils/security';
import { Card } from '../../ui/Card';
import { Chip, type ChipTone } from '../../ui/Chip';
import { DefangedValue } from '../../ui/DefangedValue';
import { RelativeTime } from '../../ui/RelativeTime';

export interface IndicatorsPanelProps {
  indicators: Indicator[];
  enrichedResults?: EnrichedIndicatorResult[];
  createdAt: string;
}

function observableKindForType(type: string): ObservableKind {
  const upper = type.toUpperCase();
  if (upper === 'URL') return 'url';
  if (upper === 'IP') return 'ip';
  if (upper === 'DOMAIN') return 'domain';
  if (upper === 'EMAIL') return 'email';
  if (upper.includes('HASH') || upper === 'SHA256' || upper === 'MD5') return 'hash';
  return 'auto';
}

function toneForVerdict(verdict: string | undefined): ChipTone {
  const v = (verdict || 'unknown').toLowerCase();
  if (v === 'malicious') return 'fail';
  if (v === 'suspicious') return 'warning';
  if (v === 'benign') return 'pass';
  return 'neutral';
}

export function IndicatorsPanel({ indicators, enrichedResults, createdAt }: IndicatorsPanelProps) {
  const enrichByValue = new Map<string, EnrichedIndicatorResult>();
  for (const res of enrichedResults || []) {
    enrichByValue.set(res.indicator.toLowerCase(), res);
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-ink-primary">
            Extracted Indicators ({indicators.length})
          </h2>
          <p className="text-xs text-ink-muted">
            Indicators are defanged by default; copying selects safe text unless toggled raw. Raw reveal never renders a clickable link.
          </p>
        </div>
      </div>

      {indicators.length === 0 ? (
        <Card>
          <Card.Body>
            <p className="text-sm text-ink-secondary">No indicators were extracted from this message.</p>
          </Card.Body>
        </Card>
      ) : (
        <Card>
          <Card.Body className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                  <tr>
                    <th scope="col" className="px-4 py-3">Type</th>
                    <th scope="col" className="px-4 py-3">Value</th>
                    <th scope="col" className="px-4 py-3">Reputation / Provider</th>
                    <th scope="col" className="px-4 py-3">Confidence</th>
                    <th scope="col" className="px-4 py-3 text-right">First seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line-subtle">
                  {indicators.map((ind) => {
                    const liveEnrich = enrichByValue.get(ind.value.toLowerCase());
                    const verdict = liveEnrich?.verdict || ind.threatVerdict || 'unknown';
                    const provider = liveEnrich?.source || (ind.source !== verdict ? ind.source : '');
                    const isMockProvider =
                      Boolean(liveEnrich?.tags?.includes('mock')) ||
                      provider.toLowerCase().includes('mock');
                    const confidencePct = liveEnrich
                      ? Math.round(liveEnrich.confidence)
                      : Math.round((ind.confidence || 0) * 100);
                    const firstSeen = liveEnrich?.first_seen || ind.firstSeen || createdAt;

                    return (
                      <tr key={ind.id}>
                        <td className="px-4 py-3 font-mono font-medium text-accent whitespace-nowrap">
                          {ind.type}
                        </td>
                        <td className="px-4 py-3 max-w-[340px]">
                          <DefangedValue
                            value={ind.value}
                            kind={observableKindForType(ind.type)}
                            allowReveal
                          />
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Chip label={verdict.toUpperCase()} tone={toneForVerdict(verdict)} />
                            {provider ? (
                              <Chip label={provider} tone="info" />
                            ) : (
                              <span className="text-ink-muted">Persisted · run Enrich IOCs for source</span>
                            )}
                            {isMockProvider && <Chip label="Mock provider" tone="warning" />}
                            {ind.isPrivate && <Chip label="Private / skipped" tone="neutral" />}
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-ink-primary whitespace-nowrap">
                          {confidencePct}%
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <RelativeTime iso={firstSeen} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card.Body>
        </Card>
      )}
    </div>
  );
}
