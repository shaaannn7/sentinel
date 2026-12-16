import React, { useMemo, useState } from 'react';
import type { InvestigationDetail } from '../../../lib/api/types';
import { defangObservable } from '../../../lib/utils/security';
import SafeEmailBody from '../../SafeEmailBody';
import { Card } from '../../ui/Card';
import { Chip, type ChipTone } from '../../ui/Chip';
import { DefangedValue } from '../../ui/DefangedValue';
import { KeyValueList } from '../../ui/KeyValueList';

export function EmailPanel({ artifact }: { artifact: InvestigationDetail['artifact'] }) {
  const [headerFilter, setHeaderFilter] = useState('');

  const filteredHeaders = useMemo(() => {
    const q = headerFilter.trim().toLowerCase();
    if (!q) return artifact.headers;
    return artifact.headers.filter(
      (h) => h.name.toLowerCase().includes(q) || h.value.toLowerCase().includes(q),
    );
  }, [artifact.headers, headerFilter]);

  return (
    <div className="space-y-6">
      <Card>
        <Card.Header>
          <h2 className="text-base font-semibold text-ink-primary">Envelope &amp; Message Headers</h2>
        </Card.Header>
        <Card.Body className="grid gap-4 md:grid-cols-2 text-xs">
          <div className="space-y-1">
            <div className="text-ink-muted font-medium">From</div>
            <div className="font-mono text-ink-primary break-all">
              <DefangedValue value={artifact.from || '(none)'} kind="text" allowReveal={false} />
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-ink-muted font-medium">To</div>
            <div className="font-mono text-ink-primary break-all">
              <DefangedValue value={artifact.to.join(', ') || '(none)'} kind="text" allowReveal={false} />
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-ink-muted font-medium">Reply-To</div>
            <div className="font-mono text-ink-primary break-all">
              <DefangedValue value={artifact.replyTo.join(', ') || '(none)'} kind="text" allowReveal={false} />
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-ink-muted font-medium">Message-ID</div>
            <div className="font-mono text-ink-secondary break-all">{artifact.messageId || '(none)'}</div>
          </div>
        </Card.Body>
      </Card>

      <div className="space-y-2">
        <h2 className="text-base font-semibold text-ink-primary">Sandboxed Message Preview</h2>
        <SafeEmailBody htmlBody={artifact.htmlBody} textBody={artifact.textBody} />
      </div>

      <Card>
        <Card.Header className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-ink-primary">
            All RFC 822 Headers ({artifact.headers.length})
          </h2>
          <div>
            <label htmlFor="email-header-filter" className="sr-only">
              Filter RFC 822 headers
            </label>
            <input
              id="email-header-filter"
              type="search"
              value={headerFilter}
              onChange={(e) => setHeaderFilter(e.target.value)}
              placeholder="Filter headers..."
              className="min-h-[34px] rounded-md border border-line-control bg-surface-inset px-3 py-1 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
            />
          </div>
        </Card.Header>
        <Card.Body className="p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Header</th>
                  <th scope="col" className="px-4 py-2.5">Value</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {filteredHeaders.map((header, idx) => (
                  <tr key={`${header.name}-${idx}`}>
                    <td className="px-4 py-2.5 text-accent whitespace-nowrap align-top">{header.name}</td>
                    <td className="px-4 py-2.5 break-all text-ink-primary">{header.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card.Body>
      </Card>
    </div>
  );
}

function authTone(res: string): ChipTone {
  const lower = res.toLowerCase();
  if (lower === 'pass') return 'pass';
  if (lower === 'fail' || lower === 'permerror') return 'fail';
  if (lower === 'none') return 'neutral';
  return 'warning';
}

export function AuthenticationPanel({
  authResults,
}: {
  authResults: InvestigationDetail['artifact']['authResults'];
}) {
  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-base font-semibold text-ink-primary">Authentication Verification</h2>
        <p className="text-xs text-ink-muted">
          SPF, DKIM, and DMARC checks recorded during message ingestion and header parsing.
        </p>
      </div>

      {authResults.length === 0 ? (
        <Card>
          <Card.Body>
            <p className="text-sm text-ink-secondary">No SPF/DKIM/DMARC records were persisted for this message.</p>
          </Card.Body>
        </Card>
      ) : (
        <div className="space-y-3">
          {authResults.map((result, idx) => {
            const rawStatus = (result.rawResult || result.overall || 'none').toLowerCase();
            let parsedDetails: Array<{ label: string; value: string; mono?: boolean }> = [];
            try {
              const obj = JSON.parse(result.spf.details) as Record<string, unknown>;
              if (obj && typeof obj === 'object') {
                parsedDetails = Object.entries(obj).map(([k, v]) => ({
                  label: k,
                  value: typeof v === 'string' ? v : JSON.stringify(v),
                  mono: true,
                }));
              }
            } catch {
              parsedDetails = [{ label: 'details', value: result.spf.details, mono: true }];
            }

            return (
              <Card key={`${result.domain}-${idx}`}>
                <Card.Header className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-mono font-semibold text-ink-primary">
                    {result.protocol || 'AUTH'} · {defangObservable(result.domain, 'domain')}
                  </h3>
                  <Chip label={rawStatus.toUpperCase()} tone={authTone(rawStatus)} />
                </Card.Header>
                <Card.Body>
                  {parsedDetails.length > 0 ? (
                    <KeyValueList columns={2}>
                      {parsedDetails.map((d) => (
                        <KeyValueList.Item key={d.label} label={d.label} mono={d.mono}>
                          {d.value}
                        </KeyValueList.Item>
                      ))}
                    </KeyValueList>
                  ) : (
                    <p className="text-xs text-ink-muted">No additional verification parameters recorded.</p>
                  )}
                </Card.Body>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
