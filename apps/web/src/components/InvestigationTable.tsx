import React from 'react';
import Link from 'next/link';
import Router from 'next/router';
import { useNewlyArrivedIds, withViewTransition } from '../lib/motion/viewTransitions';
import type { Verdict } from '../lib/api/types';
import { defangObservable } from '../lib/utils/security';
import { Chip, type ChipTone } from './ui/Chip';
import { DataTable } from './ui/DataTable';
import { RelativeTime } from './ui/RelativeTime';
import { ScoreBar } from './ui/ScoreBar';
import { VerdictBadge } from './ui/VerdictBadge';

export interface InvestigationRow {
  id: string;
  externalId: string;
  subject: string;
  sender: string;
  verdict: Verdict;
  riskScore: number;
  status: 'queued' | 'pending' | 'processing' | 'completed' | 'failed';
  createdAt: string;
}

export interface InvestigationTableProps {
  investigations: InvestigationRow[];
  isLoading?: boolean;
  onRowClick?: (id: string) => void;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: React.ReactNode;
  caption?: string;
  className?: string;
}

function toneForStatus(status: InvestigationRow['status']): ChipTone {
  if (status === 'completed') return 'pass';
  if (status === 'failed') return 'fail';
  if (status === 'queued' || status === 'processing') return 'info';
  return 'warning';
}

export default function InvestigationTable({
  investigations,
  isLoading = false,
  onRowClick,
  emptyTitle = 'No investigations found',
  emptyDescription = 'Upload a .eml or .msg file to analyze headers, links, and deterministic rules.',
  emptyAction,
  caption = 'Investigations list',
  className,
}: InvestigationTableProps) {
  const rowIds = investigations.map((row) => row.id);
  const newlyArrived = useNewlyArrivedIds(rowIds);

  const handleActivateRow = (id: string) => {
    if (onRowClick) {
      onRowClick(id);
      return;
    }
    const href = `/investigations/${encodeURIComponent(id)}/overview`;
    if (Router && Router.router && typeof Router.push === 'function') {
      void withViewTransition(() => Router.push(href));
    }
  };

  return (
    <DataTable
      caption={caption}
      scrollLabel={caption}
      rowIds={rowIds}
      onActivateRow={handleActivateRow}
      className={className}
    >
      <DataTable.Header>
        <DataTable.Column className="px-2.5 sm:px-4">Verdict</DataTable.Column>
        <DataTable.Column className="px-2.5 sm:px-4">Score</DataTable.Column>
        <DataTable.Column className="px-2.5 sm:px-4">Subject</DataTable.Column>
        <DataTable.Column className="hidden md:table-cell">Sender</DataTable.Column>
        <DataTable.Column className="hidden sm:table-cell">Status</DataTable.Column>
        <DataTable.Column align="right" className="hidden lg:table-cell">
          Received
        </DataTable.Column>
      </DataTable.Header>

      <DataTable.Body>
        {isLoading ? (
          <DataTable.Loading colSpan={6} rows={6} />
        ) : investigations.length === 0 ? (
          <DataTable.Empty
            colSpan={6}
            title={emptyTitle}
            description={emptyDescription}
            action={emptyAction}
          />
        ) : (
          investigations.map((row) => {
            const href = `/investigations/${encodeURIComponent(row.id)}/overview`;
            const safeSender = row.sender ? defangObservable(row.sender, 'email') : 'unknown';

            return (
              <DataTable.Row
                key={row.id}
                rowId={row.id}
                className={newlyArrived.has(row.id) ? 'sentinel-row-new' : undefined}
              >
                <DataTable.Cell className="whitespace-nowrap px-2.5 sm:px-4">
                  <VerdictBadge verdict={row.verdict} size="sm" />
                </DataTable.Cell>

                <DataTable.Cell className="whitespace-nowrap px-2.5 sm:px-4">
                  <ScoreBar score={row.riskScore} verdict={row.verdict} className="min-w-[92px] sm:min-w-[116px]" />
                </DataTable.Cell>

                <DataTable.Cell className="px-2.5 sm:px-4 max-w-[180px] sm:max-w-[280px] xl:max-w-[380px]">
                  <Link
                    href={href}
                    className="block font-medium text-ink-primary hover:text-accent transition-colors truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded"
                    title={row.subject || '(no subject)'}
                  >
                    {row.subject || '(no subject)'}
                  </Link>
                  <span className="block text-xs font-mono text-ink-muted truncate">
                    {row.externalId}
                  </span>
                </DataTable.Cell>

                <DataTable.Cell className="hidden md:table-cell max-w-[200px] xl:max-w-[250px]">
                  <span className="block font-mono text-xs text-ink-secondary truncate" title={safeSender}>
                    {safeSender}
                  </span>
                </DataTable.Cell>

                <DataTable.Cell className="hidden sm:table-cell whitespace-nowrap">
                  <Chip label={row.status} tone={toneForStatus(row.status)} variant="dot" />
                </DataTable.Cell>

                <DataTable.Cell align="right" className="hidden lg:table-cell whitespace-nowrap">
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
