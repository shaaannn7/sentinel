import React from 'react';
import Link from 'next/link';
import { Brain, CheckSquare } from 'lucide-react';
import { ApiError } from '../../lib/api/client';
import type { BrainStatus, FeedbackListResponse } from '../../lib/api/types';
import { Card } from '../ui/Card';
import { Chip } from '../ui/Chip';
import { RelativeTime } from '../ui/RelativeTime';
import { SkeletonText } from '../ui/Skeleton';

export interface SecondaryMetricsProps {
  brainData?: BrainStatus;
  brainLoading: boolean;
  brainError: unknown;
  feedbackData?: FeedbackListResponse;
  feedbackLoading: boolean;
  feedbackError: unknown;
}

function formatError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function SecondaryMetrics({
  brainData,
  brainLoading,
  brainError,
  feedbackData,
  feedbackLoading,
  feedbackError,
}: SecondaryMetricsProps) {
  const accuracy = brainData?.metrics?.accuracy;
  const hasModelMetrics = Boolean(brainData?.model_loaded && typeof accuracy === 'number');
  const summary = feedbackData?.summary || {};
  const correctCount = summary.correct ?? 0;
  const fpCount = summary.false_positive ?? 0;
  const fnCount = summary.false_negative ?? 0;

  return (
    <section aria-label="Secondary metrics" className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* 1. Brain Holdout Evaluation (plain language + dataset + disclaimer) */}
      <Card>
        <Card.Header
          actions={
            <Link
              href="/brain"
              className="text-xs font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
            >
              Brain &amp; Drift →
            </Link>
          }
        >
          <Card.Title className="flex items-center gap-2 text-base">
            <Brain className="w-4 h-4 text-accent shrink-0" aria-hidden="true" />
            <span>Advisory classifier evaluation</span>
          </Card.Title>
          <Card.Description>
            Secondary ML risk signal; deterministic rules control investigation verdicts.
          </Card.Description>
        </Card.Header>

        <Card.Body className="space-y-3">
          {brainLoading ? (
            <SkeletonText lines={3} />
          ) : brainError || !hasModelMetrics || !brainData ? (
            <div className="space-y-2">
              <Chip
                label={brainError ? 'Metrics unavailable' : 'Advisory model offline'}
                tone="warning"
              />
              <p className="text-sm text-ink-secondary">
                {brainError
                  ? `Unavailable (${formatError(brainError, 'Brain endpoint error')}).`
                  : 'No signed holdout model is loaded in this runtime.'}{' '}
                <Link
                  href="/brain"
                  className="font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded"
                >
                  Open Brain &amp; Drift for details
                </Link>
                .
              </p>
            </div>
          ) : (
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div>
                  <div className="text-xs font-medium text-ink-secondary">
                    Holdout classification accuracy
                  </div>
                  <div className="text-2xl font-semibold font-mono tabular-nums text-ink-primary">
                    {(accuracy! * 100).toFixed(1)}%
                  </div>
                </div>
                <Chip label={`Brain v${brainData.version}`} tone="info" />
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-secondary">
                <span>
                  Dataset: {brainData.metrics.n_test.toLocaleString()} holdout /{' '}
                  {brainData.metrics.n_train.toLocaleString()} train emails
                </span>
                {brainData.metrics.trained_at && (
                  <span>
                    Evaluated <RelativeTime iso={brainData.metrics.trained_at} />
                  </span>
                )}
              </div>

              <p className="text-xs text-ink-muted">
                Measured on a test set, not a guarantee of real-world accuracy.
              </p>
            </div>
          )}
        </Card.Body>
      </Card>

      {/* 2. Analyst Feedback Coverage */}
      <Card>
        <Card.Header
          actions={
            <Link
              href="/reports"
              className="text-xs font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
            >
              Security Reports →
            </Link>
          }
        >
          <Card.Title className="flex items-center gap-2 text-base">
            <CheckSquare className="w-4 h-4 text-accent shrink-0" aria-hidden="true" />
            <span>Analyst feedback activity</span>
          </Card.Title>
          <Card.Description>
            Recorded verdict reviews used to monitor false positives and drift.
          </Card.Description>
        </Card.Header>

        <Card.Body>
          {feedbackLoading ? (
            <SkeletonText lines={3} />
          ) : feedbackError || !feedbackData ? (
            <div className="space-y-1.5">
              <Chip label="Unavailable" tone="warning" />
              <p className="text-sm text-ink-secondary">
                {formatError(feedbackError, 'Unable to read analyst feedback metrics.')}
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-3 text-center">
                <div className="rounded-md border border-line-subtle bg-surface-inset/50 p-2.5">
                  <div className="text-lg font-semibold font-mono tabular-nums text-verdict-benign-fg">
                    {correctCount}
                  </div>
                  <div className="text-xs text-ink-muted">Confirmed</div>
                </div>
                <div className="rounded-md border border-line-subtle bg-surface-inset/50 p-2.5">
                  <div className="text-lg font-semibold font-mono tabular-nums text-verdict-suspicious-fg">
                    {fpCount}
                  </div>
                  <div className="text-xs text-ink-muted">False positive</div>
                </div>
                <div className="rounded-md border border-line-subtle bg-surface-inset/50 p-2.5">
                  <div className="text-lg font-semibold font-mono tabular-nums text-verdict-malicious-fg">
                    {fnCount}
                  </div>
                  <div className="text-xs text-ink-muted">False negative</div>
                </div>
              </div>
              <p className="text-xs text-ink-muted">
                {feedbackData.total} total verdict review{feedbackData.total === 1 ? '' : 's'} recorded in active tenant.
              </p>
            </div>
          )}
        </Card.Body>
      </Card>
    </section>
  );
}
