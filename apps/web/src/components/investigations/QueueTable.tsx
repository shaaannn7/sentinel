import React, { useMemo } from 'react';
import Link from 'next/link';
import Router from 'next/router';
import { useNewlyArrivedIds, withViewTransition } from '../../lib/motion/viewTransitions';
import type { FeedbackResponse, InvestigationListParams, InvestigationSummary } from '../../lib/api/types';
import { defangObservable } from '../../lib/utils/security';
import { Chip, type ChipTone } from '../ui/Chip';
import { DataTable } from '../ui/DataTable';
import { RelativeTime } from '../ui/RelativeTime';
import { ScoreBar } from '../ui/ScoreBar';
import { VerdictBadge } from '../ui/VerdictBadge';

export interface QueueTableProps {
  investigations: InvestigationSummary[];
  isLoading: boolean;
  selectedIds: string[];
  onToggleRow: (id: string) => void;
  onToggleAll: (checked: boolean) => void;
  sortBy: NonNullable<InvestigationListParams['sortBy']>;
  sortOrder: NonNullable<InvestigationListParams['sortOrder']>;
  onSortChange: (key: string) => void;
  feedbackByInvestigationId: Map<string, FeedbackResponse>;
  feedbackCapped: boolean;
  emptyTitle: string;
  emptyDescription: string;
  emptyAction?: React.ReactNode;
}

function toneForStatus(status: InvestigationSummary['status']): ChipTone {
  if (status === 'completed') return 'pass';
  if (status === 'failed') return 'fail';
  if (status === 'queued' || status === 'processing') return 'info';
  return 'warning';
}

function feedbackChipProps(
  fb: FeedbackResponse | undefined,
  feedbackCapped: boolean,
): { label: string; tone: ChipTone } {
  if (!fb) {
    return feedbackCapped
      ? { label: 'Check detail', tone: 'neutral' }
      : { label: 'Unreviewed', tone: 'neutral' };
  }
  if (fb.label === 'correct') return { label: 'Confirmed', tone: 'pass' };
  if (fb.label === 'false_positive') return { label: 'False positive', tone: 'warning' };
  if (fb.label === 'false_negative') return { label: 'False negative', tone: 'fail' };
  return { label: fb.label, tone: 'neutral' };
}

export function QueueTable({
  investigations,
  isLoading,
  selectedIds,
  onToggleRow,
  onToggleAll,
  sortBy,
  sortOrder,
  onSortChange,
  feedbackByInvestigationId,
  feedbackCapped,
  emptyTitle,
  emptyDescription,
  emptyAction,
}: QueueTableProps) {
  const rowIds = investigations.map((row) => row.id);
  const newlyArrived = useNewlyArrivedIds(rowIds);
  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);
  const allSelected = rowIds.length > 0 && rowIds.every((id) => selectedSet.has(id));

  const handleActivateRow = (id: string) => {
    const href = `/investigations/${encodeURIComponent(id)}/overview`;
    if (Router && Router.router && typeof Router.push === 'function') {
      void withViewTransition(() => Router.push(href));
    }
  };

  return (
    <DataTable
      caption="Investigation triage queue"
      scrollLabel="Investigation queue table"
      rowIds={rowIds}
      selectedIds={selectedSet}
      onToggleRow={onToggleRow}
      onActivateRow={handleActivateRow}
      sortKey={sortBy}
      sortOrder={sortOrder}
      onSortChange={onSortChange}
    >
      <DataTable.Header>
        <th scope="col" className="px-2 sm:px-3 py-3 w-10">
          <label className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] md:min-w-[28px] md:min-h-[28px] cursor-pointer">
            <input
              type="checkbox"
              checked={allSelected}
              onChange={(e) => onToggleAll(e.target.checked)}
              aria-label="Select all investigations on page"
              className="h-4 w-4 rounded border-line-control bg-surface-inset text-accent"
            />
          </label>
        </th>
        <DataTable.Column sortKey="verdict" className="px-2 sm:px-3">
          Verdict
        </DataTable.Column>
        <DataTable.Column sortKey="risk_score" className="px-2 sm:px-3">
          Score
        </DataTable.Column>
        <DataTable.Column className="px-2 sm:px-3">Subject</DataTable.Column>
        <DataTable.Column className="hidden md:table-cell px-2 sm:px-3">Sender</DataTable.Column>
        <DataTable.Column sortKey="status" className="hidden sm:table-cell px-2 sm:px-3">
          Status
        </DataTable.Column>
        <DataTable.Column className="hidden xl:table-cell px-2 sm:px-3">Review</DataTable.Column>
        <DataTable.Column sortKey="created_at" align="right" className="hidden lg:table-cell px-2 sm:px-3">
          Received
        </DataTable.Column>
      </DataTable.Header>

      <DataTable.Body>
        {isLoading ? (
          <DataTable.Loading colSpan={8} rows={8} />
        ) : investigations.length === 0 ? (
          <DataTable.Empty
            colSpan={8}
            title={emptyTitle}
            description={emptyDescription}
            action={emptyAction}
          />
        ) : (
          investigations.map((row) => {
            const href = `/investigations/${encodeURIComponent(row.id)}/overview`;
            const safeSender = row.sender ? defangObservable(row.sender, 'email') : 'unknown';
            const fbChip = feedbackChipProps(feedbackByInvestigationId.get(row.id), feedbackCapped);

            return (
              <DataTable.Row
                key={row.id}
                rowId={row.id}
                className={newlyArrived.has(row.id) ? 'sentinel-row-new' : undefined}
              >
                <DataTable.SelectCell rowId={row.id} label={`Select investigation ${row.externalId}`} />

                <DataTable.Cell className="whitespace-nowrap px-2 sm:px-3">
                  <VerdictBadge verdict={row.verdict} size="sm" />
                </DataTable.Cell>

                <DataTable.Cell className="whitespace-nowrap px-2 sm:px-3">
                  <ScoreBar score={row.riskScore} verdict={row.verdict} className="min-w-[88px] sm:min-w-[104px]" />
                </DataTable.Cell>

                <DataTable.Cell className="px-2 sm:px-3 max-w-[170px] sm:max-w-[195px] xl:max-w-[210px] min-[1400px]:max-w-[220px]">
                  <Link
                    href={href}
                    className="block font-medium text-ink-primary hover:text-accent transition-colors truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded"
                    title={row.subject || '(no subject)'}
                  >
                    {row.subject || '(no subject)'}
                  </Link>
                  <span className="block text-xs font-mono text-ink-muted truncate">{row.externalId}</span>
                </DataTable.Cell>

                <DataTable.Cell className="hidden md:table-cell px-2 sm:px-3 max-w-[150px] xl:max-w-[175px] min-[1400px]:max-w-[195px]">
                  <span className="block font-mono text-xs text-ink-secondary truncate" title={safeSender}>
                    {safeSender}
                  </span>
                </DataTable.Cell>

                <DataTable.Cell className="hidden sm:table-cell whitespace-nowrap px-2 sm:px-3">
                  <Chip label={row.status} tone={toneForStatus(row.status)} variant="dot" />
                </DataTable.Cell>

                <DataTable.Cell className="hidden xl:table-cell whitespace-nowrap px-2 sm:px-3">
                  <Chip label={fbChip.label} tone={fbChip.tone} variant="dot" />
                </DataTable.Cell>

                <DataTable.Cell align="right" className="hidden lg:table-cell whitespace-nowrap px-2 sm:px-3">
                  <RelativeTime iso={row.createdAt} />
                </DataTable.Cell>
              </DataTable.Row>
            );
          })
        )}
      </DataTable.Body>
    </DataTable>
  );
}
