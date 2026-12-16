import React from 'react';
import { AlertTriangle, Clock } from 'lucide-react';
import type { InvestigationDetail } from '../../../lib/api/types';
import { defangObservable } from '../../../lib/utils/security';
import { Card } from '../../ui/Card';
import { Chip, type ChipTone } from '../../ui/Chip';
import { RelativeTime } from '../../ui/RelativeTime';

export interface TimelinePanelProps {
  receivedHops: InvestigationDetail['artifact']['receivedHops'];
  timeline: InvestigationDetail['timeline'];
  stages: InvestigationDetail['analysisStages'];
}

function parseHopTimeMs(raw: string | undefined): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const normalized = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)
    ? `${trimmed.replace(' ', 'T')}Z`
    : trimmed;
  const ms = Date.parse(normalized);
  return Number.isNaN(ms) ? null : ms;
}

function formatHopDelta(deltaMs: number): { label: string; anomaly: string | null } {
  if (deltaMs < -5000) {
    return {
      label: `-${Math.round(Math.abs(deltaMs) / 1000)} s (skew)`,
      anomaly: 'Negative hop delta detected (clock skew or forged Received timestamp)',
    };
  }
  const abs = Math.max(0, deltaMs);
  if (abs > 15 * 60_000) {
    const mins = Math.round(abs / 60_000);
    return {
      label: mins >= 60 ? `+${(mins / 60).toFixed(1)} h delay` : `+${mins} min delay`,
      anomaly: 'Unusual transit delay (>15 min between SMTP relays)',
    };
  }
  if (abs < 1000) return { label: `+${Math.round(abs)} ms`, anomaly: null };
  if (abs < 60_000) return { label: `+${(abs / 1000).toFixed(1)} s`, anomaly: null };
  return { label: `+${Math.round(abs / 60_000)} min`, anomaly: null };
}

function stageTone(status: string): ChipTone {
  const s = status.toLowerCase();
  if (s === 'completed') return 'pass';
  if (s === 'failed') return 'fail';
  if (s === 'running' || s === 'processing') return 'info';
  return 'warning';
}

export function TimelinePanel({ receivedHops, timeline, stages }: TimelinePanelProps) {
  const orderedHops = [...receivedHops].sort((a, b) => a.index - b.index);

  return (
    <div className="space-y-6">
      {/* Vertical Delivery Path */}
      <Card>
        <Card.Header>
          <h2 className="text-base font-semibold text-ink-primary">
            Delivery Path ({orderedHops.length} SMTP relay{orderedHops.length === 1 ? '' : 's'})
          </h2>
          <p className="text-xs text-ink-muted">
            Vertical hop path showing inter-hop delay and anomalies. Hover any timestamp for exact local &amp; UTC time.
          </p>
        </Card.Header>
        <Card.Body>
          {orderedHops.length === 0 ? (
            <p className="text-sm text-ink-secondary">No Received relay headers were parsed.</p>
          ) : (
            <ol className="relative border-l-2 border-line-default ml-2 pl-5 space-y-4">
              {orderedHops.map((hop, idx) => {
                const curMs = parseHopTimeMs(hop.timestamp);
                const prevMs = idx > 0 ? parseHopTimeMs(orderedHops[idx - 1].timestamp) : null;
                const delta =
                  curMs !== null && prevMs !== null
                    ? formatHopDelta(curMs - prevMs)
                    : hop.delayMs !== undefined
                    ? formatHopDelta(hop.delayMs)
                    : null;

                return (
                  <li key={hop.id} className="relative">
                    <span
                      className={`absolute -left-[27px] top-1.5 w-3 h-3 rounded-full border-2 ${
                        delta?.anomaly
                          ? 'bg-status-warning-fg border-status-warning-border'
                          : 'bg-accent border-surface-raised'
                      }`}
                      aria-hidden="true"
                    />
                    <div className="rounded-lg border border-line-subtle bg-surface-inset p-3.5 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="text-xs font-mono font-semibold text-ink-primary">
                          Hop #{hop.index}: {defangObservable(hop.from, 'domain')} →{' '}
                          {defangObservable(hop.by, 'domain')}
                        </div>
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          {delta && (
                            <Chip
                              label={delta.label}
                              tone={delta.anomaly ? 'warning' : 'neutral'}
                            />
                          )}
                          {hop.timestamp ? (
                            <RelativeTime iso={hop.timestamp} />
                          ) : (
                            <span className="text-ink-muted font-mono">No timestamp</span>
                          )}
                        </div>
                      </div>

                      <div className="text-xs font-mono text-ink-muted flex flex-wrap items-center gap-3">
                        <span>
                          Relay IP:{' '}
                          {hop.ipAddress ? defangObservable(hop.ipAddress, 'ip') : 'unknown'}
                        </span>
                      </div>

                      {delta?.anomaly && (
                        <div className="flex items-center gap-1.5 text-xs text-status-warning-fg pt-1">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                          <span>{delta.anomaly}</span>
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
        </Card.Body>
      </Card>

      {/* Pipeline Execution Stages */}
      <Card>
        <Card.Header>
          <h2 className="text-base font-semibold text-ink-primary">
            Pipeline Stages ({stages.length})
          </h2>
        </Card.Header>
        <Card.Body>
          {stages.length === 0 ? (
            <p className="text-xs text-ink-muted">No recorded stage telemetry.</p>
          ) : (
            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
              {stages.map((st, idx) => (
                <div
                  key={`${st.stage}-${idx}`}
                  className="p-3 rounded-lg border border-line-subtle bg-surface-inset space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-ink-primary uppercase">{st.stage}</span>
                    <Chip label={st.status} tone={stageTone(st.status)} />
                  </div>
                  <div className="flex items-center gap-1.5 text-ink-muted">
                    <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <RelativeTime iso={st.started_at} />
                  </div>
                  {st.error && <div className="text-verdict-malicious-fg font-mono">{st.error}</div>}
                </div>
              ))}
            </div>
          )}
        </Card.Body>
      </Card>

      {/* Forensic Timeline Events */}
      <Card>
        <Card.Header>
          <h2 className="text-base font-semibold text-ink-primary">
            Forensic Events ({timeline.length})
          </h2>
        </Card.Header>
        <Card.Body>
          {timeline.length === 0 ? (
            <p className="text-xs text-ink-muted">No forensic timeline events recorded.</p>
          ) : (
            <div className="space-y-3 border-l-2 border-accent/40 pl-4">
              {timeline.map((ev) => (
                <div key={ev.id} className="space-y-0.5 text-xs">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-ink-muted">
                    {ev.timestamp ? <RelativeTime iso={ev.timestamp} /> : <span>Unknown time</span>}
                    <span>· {ev.event_type}</span>
                    <span>({ev.source})</span>
                  </div>
                  <div className="font-medium text-ink-primary text-sm">{ev.title}</div>
                  <p className="text-ink-secondary">{ev.description}</p>
                </div>
              ))}
            </div>
          )}
        </Card.Body>
      </Card>
    </div>
  );
}
