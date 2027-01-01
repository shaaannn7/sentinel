import React, { useState } from 'react';
import type { GetServerSideProps } from 'next';
import Head from 'next/head';
import { Bell, ChevronDown, ShieldAlert, Trash2 } from 'lucide-react';
import {
  Banner,
  Card,
  Chip,
  CopyButton,
  DataTable,
  DefangedValue,
  Dialog,
  KeyboardHint,
  KeyValueList,
  Menu,
  Page,
  RelativeTime,
  ScoreBar,
  Section,
  SkeletonRows,
  SkeletonText,
  ThemeSwitch,
  Tooltip,
  VerdictBadge,
  toneFromAuthResult,
  useToast,
  type SortDirection,
} from '../src/components/ui';
import { useTheme } from '../src/lib/theme/ThemeContext';

export const getServerSideProps: GetServerSideProps = async () => {
  if (process.env.NODE_ENV === 'production') {
    return { notFound: true };
  }
  return { props: {} };
};

interface SampleRow {
  id: string;
  externalId: string;
  subject: string;
  verdict: 'malicious' | 'phishing' | 'suspicious' | 'benign' | 'unknown';
  score: number;
  createdAt: string;
}

const SAMPLE_ROWS: SampleRow[] = [
  {
    id: '1',
    externalId: 'INV-E014CB5E',
    subject: 'Urgent verification required for billing portal',
    verdict: 'malicious',
    score: 86,
    createdAt: '2026-12-13T14:20:00Z',
  },
  {
    id: '2',
    externalId: 'INV-76D3F7F9',
    subject: 'Updated remittance advice',
    verdict: 'suspicious',
    score: 44,
    createdAt: '2026-12-13T12:05:00Z',
  },
  {
    id: '3',
    externalId: 'INV-B1E4B083',
    subject: 'Team weekly sync notes',
    verdict: 'benign',
    score: 0,
    createdAt: '2026-12-12T17:45:00Z',
  },
];

const COLOR_TOKENS = [
  { token: '--bg-surface', label: 'Surface (Canvas)', swatchClass: 'bg-surface border-line-control' },
  { token: '--bg-surface-raised', label: 'Surface Raised (Cards / Sidebar)', swatchClass: 'bg-surface-raised border-line-control' },
  { token: '--bg-surface-elevated', label: 'Surface Elevated (Hover / Header)', swatchClass: 'bg-surface-elevated border-line-control' },
  { token: '--bg-surface-inset', label: 'Surface Inset (Inputs / Code)', swatchClass: 'bg-surface-inset border-line-control' },
  { token: '--accent', label: 'Accent (Cobalt Interactive)', swatchClass: 'bg-accent border-line-control' },
  { token: '--focus-ring', label: 'Focus Ring (2px WCAG AA)', swatchClass: 'bg-focusRing border-line-control' },
  { token: '--verdict-malicious-accent', label: 'Verdict Malicious', swatchClass: 'bg-verdict-malicious-accent border-line-control' },
  { token: '--verdict-phishing-accent', label: 'Verdict Phishing', swatchClass: 'bg-verdict-phishing-accent border-line-control' },
  { token: '--verdict-suspicious-accent', label: 'Verdict Suspicious', swatchClass: 'bg-verdict-suspicious-accent border-line-control' },
  { token: '--verdict-benign-accent', label: 'Verdict Benign', swatchClass: 'bg-verdict-benign-accent border-line-control' },
  { token: '--verdict-unknown-accent', label: 'Verdict Unknown', swatchClass: 'bg-verdict-unknown-accent border-line-control' },
];

export default function DesignGalleryPage() {
  const { resolvedTheme } = useTheme();
  const { pushToast } = useToast();
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set(['1']));
  const [sortKey, setSortKey] = useState<'score' | 'subject'>('score');
  const [sortOrder, setSortOrder] = useState<SortDirection>('desc');
  const [tableState, setTableState] = useState<'data' | 'loading' | 'empty'>('data');
  const [revealAuditLog, setRevealAuditLog] = useState<string | null>(null);
  const [lastActivated, setLastActivated] = useState<string | null>(null);

  const sortedRows = [...SAMPLE_ROWS].sort((a, b) => {
    const dir = sortOrder === 'asc' ? 1 : -1;
    if (sortKey === 'score') return (a.score - b.score) * dir;
    return a.subject.localeCompare(b.subject) * dir;
  });

  const toggleSort = (key: string) => {
    const nextKey = key as 'score' | 'subject';
    if (sortKey === nextKey) {
      setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortKey(nextKey);
      setSortOrder('desc');
    }
  };

  const toggleRow = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  return (
    <>
      <Head>
        <title>Design System Gallery — SENTINEL (Dev Only)</title>
      </Head>

      <main className="min-h-screen bg-surface text-ink-primary">
        <div className="border-b border-line-subtle bg-surface-raised">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 min-h-14 py-2 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="font-semibold text-base text-ink-primary whitespace-nowrap">SENTINEL Design System</span>
              <span className="rounded-md border border-line-default bg-surface-elevated px-2 py-0.5 text-xs font-mono text-ink-secondary whitespace-nowrap">
                dev-only gallery · {resolvedTheme}
              </span>
            </div>
            <ThemeSwitch />
          </div>
        </div>

        <Page.Frame>
          <Page.Header
            eyebrow="Stage 1 Component & Token Verification"
            title="Design Tokens & Primitives"
            description="Semantic tokens, WCAG 2.2 AA contrast hierarchy, typography scale (>=12px secondary, >=14px body), and composable React 18 primitives."
          />

          <Page.Body>
            {/* 1. Token Swatches */}
            <Section title="Color & Semantic Tokens" description="Active CSS variables resolved in the selected theme.">
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {COLOR_TOKENS.map((item) => (
                  <Card key={item.token}>
                    <Card.Body className="p-3.5 flex items-center gap-3">
                      <span className={`w-9 h-9 rounded-md border shrink-0 ${item.swatchClass}`} aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-ink-primary truncate">{item.label}</div>
                        <div className="text-xs font-mono text-ink-muted truncate">{item.token}</div>
                      </div>
                    </Card.Body>
                  </Card>
                ))}
              </div>
            </Section>

            {/* 2. Typography */}
            <Section title="Typography & Tabular Numerals" description="Interface labels in sans-serif; monospace reserved strictly for IDs, hashes, IPs, and headers.">
              <Card>
                <Card.Body className="space-y-3">
                  <div className="text-3xl font-semibold text-ink-primary">Page Display Heading (30px / 1.875rem)</div>
                  <div className="text-2xl font-semibold text-ink-primary">Primary Page Title (24px / 1.5rem)</div>
                  <div className="text-lg font-semibold text-ink-primary">Section Heading (18px / 1.125rem)</div>
                  <p className="text-sm text-ink-secondary max-w-2xl">
                    Minimum body copy (14px / 0.875rem). Used for analyst guidance, triage descriptions, and narrative findings.
                  </p>
                  <div className="flex flex-wrap items-center gap-4 text-xs text-ink-muted">
                    <span>Minimum secondary label (12px / 0.75rem)</span>
                    <span className="font-mono text-ink-primary tabular-nums">ID: INV-E014CB5E · Score: 86/100 · Time: 02:36</span>
                  </div>
                </Card.Body>
              </Card>
            </Section>

            {/* 3. Verdict, ScoreBar & Auth Chips */}
            <Section title="Verdict Badges, Score Bars & Authentication Chips" description="Shared symbols and semantic states with SENTINEL CLI.">
              <Card>
                <Card.Body className="space-y-5">
                  <div className="flex flex-wrap items-center gap-3">
                    <VerdictBadge verdict="malicious" />
                    <VerdictBadge verdict="phishing" />
                    <VerdictBadge verdict="suspicious" />
                    <VerdictBadge verdict="benign" />
                    <VerdictBadge verdict="unknown" />
                    <VerdictBadge verdict="malicious" size="sm" />
                    <VerdictBadge verdict="benign" size="lg" />
                  </div>

                  <div className="grid sm:grid-cols-2 gap-4">
                    <ScoreBar score={86} verdict="malicious" showThresholds label="Malicious score" />
                    <ScoreBar score={44} verdict="suspicious" showThresholds label="Suspicious score" />
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Chip label="SPF" value="PASS" tone={toneFromAuthResult('pass')} />
                    <Chip label="DKIM" value="FAIL" tone={toneFromAuthResult('fail')} />
                    <Chip label="DMARC" value="SOFTFAIL" tone={toneFromAuthResult('softfail')} />
                    <Chip label="ARC" value="NONE" tone={toneFromAuthResult('none')} />
                    <Chip label="Mode" value="Read-Only" tone="info" />
                  </div>
                </Card.Body>
              </Card>
            </Section>

            {/* 4. DefangedValue, RelativeTime, KeyValueList, CopyButton & KeyboardHint */}
            <Section title="Forensic Observables & Metadata Primitives">
              <div className="grid lg:grid-cols-2 gap-4">
                <Card>
                  <Card.Header>
                    <Card.Title>DefangedValue &amp; Copy Controls</Card.Title>
                    <Card.Description>Always renders and copies defanged values; reveal action never creates a link.</Card.Description>
                  </Card.Header>
                  <Card.Body className="space-y-3">
                    <KeyValueList columns={1}>
                      <KeyValueList.Item label="Extracted URL">
                        <DefangedValue
                          value="https://login.paypa1-example.test/auth?id=9"
                          kind="url"
                          onRevealRaw={(raw) => setRevealAuditLog(`Audited raw reveal: ${raw.slice(0, 24)}...`)}
                        />
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Originating IP">
                        <DefangedValue value="203.0.113.42" kind="ip" />
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Sender Address">
                        <DefangedValue value="security@paypa1-example.test" kind="email" />
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Relative & Absolute Time">
                        <RelativeTime iso="2026-12-13T14:20:00Z" now={new Date('2026-12-13T14:45:00Z')} />
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Direct Copy & Keyboard Hints">
                        <div className="flex flex-wrap items-center gap-3">
                          <CopyButton value="INV-E014CB5E" label="Copy ID" showText />
                          <KeyboardHint keys={['g', 'i']} label="Queue" />
                          <KeyboardHint keys="/" label="Search" />
                        </div>
                      </KeyValueList.Item>
                    </KeyValueList>
                    {revealAuditLog && (
                      <p role="status" className="text-xs font-mono text-status-warning-fg">
                        {revealAuditLog}
                      </p>
                    )}
                  </Card.Body>
                </Card>

                <Card>
                  <Card.Header>
                    <Card.Title>Banners &amp; Loading Skeletons</Card.Title>
                  </Card.Header>
                  <Card.Body className="space-y-3">
                    <Banner tone="info" title="Read-only mailbox connector">
                      Gmail ingestion fetches headers and MIME bytes only.
                    </Banner>
                    <Banner tone="warning" title="Optional ML layer offline">
                      Deterministic engine active; Brain v2 requires skops.
                    </Banner>
                    <Banner tone="error" title="Authentication required">
                      Session expired. Sign in to resume triage.
                    </Banner>
                    <SkeletonText lines={2} />
                    <SkeletonRows rows={2} />
                  </Card.Body>
                </Card>
              </div>
            </Section>

            {/* 5. DataTable */}
            <Section
              title="DataTable Primitive"
              description="Semantic table with sorting, row checkboxes, sticky header, keyboard navigation (j/k/x/Enter), and loading/empty states."
              actions={
                <div className="flex items-center gap-2">
                  {(['data', 'loading', 'empty'] as const).map((st) => (
                    <button
                      key={st}
                      type="button"
                      onClick={() => setTableState(st)}
                      className={`px-2.5 py-1 rounded-md border text-xs font-medium capitalize min-h-[32px] ${
                        tableState === st
                          ? 'bg-accent-fill text-accent-fill-fg border-accent-fill'
                          : 'bg-surface-raised text-ink-secondary border-line-control'
                      }`}
                    >
                      {st}
                    </button>
                  ))}
                </div>
              }
            >
              <DataTable
                caption="Sample investigations table"
                scrollLabel="Sample investigations queue"
                rowIds={tableState === 'data' ? sortedRows.map((r) => r.id) : []}
                selectedIds={selectedIds}
                onToggleRow={toggleRow}
                onActivateRow={(id) => setLastActivated(`Activated row ${id}`)}
                sortKey={sortKey}
                sortOrder={sortOrder}
                onSortChange={toggleSort}
              >
                <DataTable.Header>
                  <DataTable.Column className="w-11">
                    <span className="sr-only">Select</span>
                  </DataTable.Column>
                  <DataTable.Column>Verdict</DataTable.Column>
                  <DataTable.Column sortKey="score">Risk Score</DataTable.Column>
                  <DataTable.Column sortKey="subject">Subject</DataTable.Column>
                  <DataTable.Column>ID</DataTable.Column>
                  <DataTable.Column>Received</DataTable.Column>
                </DataTable.Header>
                <DataTable.Body>
                  {tableState === 'loading' ? (
                    <DataTable.Loading colSpan={6} rows={3} />
                  ) : tableState === 'empty' ? (
                    <DataTable.Empty
                      colSpan={6}
                      title="No matching investigations"
                      description="Clear filters or upload a new .eml message."
                    />
                  ) : (
                    sortedRows.map((row) => (
                      <DataTable.Row key={row.id} rowId={row.id}>
                        <DataTable.SelectCell rowId={row.id} label={`Select ${row.externalId}`} />
                        <DataTable.Cell>
                          <VerdictBadge verdict={row.verdict} size="sm" />
                        </DataTable.Cell>
                        <DataTable.Cell className="w-40">
                          <ScoreBar score={row.score} verdict={row.verdict} />
                        </DataTable.Cell>
                        <DataTable.Cell className="max-w-md font-medium">{row.subject}</DataTable.Cell>
                        <DataTable.Cell className="font-mono text-xs text-ink-secondary">{row.externalId}</DataTable.Cell>
                        <DataTable.Cell>
                          <RelativeTime iso={row.createdAt} now={new Date('2026-12-13T15:00:00Z')} />
                        </DataTable.Cell>
                      </DataTable.Row>
                    ))
                  )}
                </DataTable.Body>
              </DataTable>
              {lastActivated && (
                <p role="status" className="text-xs text-ink-secondary">
                  {lastActivated}
                </p>
              )}
            </Section>

            {/* 6. Overlays: Dialog, Menu, Tooltip, Toast */}
            <Section title="Interactive Overlays" description="Keyboard-trapped Dialog, Menu, Tooltip, and non-blocking Toast alerts.">
              <Card>
                <Card.Body className="flex flex-wrap items-center gap-3">
                  <Dialog>
                    <Dialog.Trigger className="inline-flex items-center gap-2 rounded-md border border-status-error-border bg-status-error-bg px-3 py-2 text-sm font-medium text-status-error-fg min-h-[36px]">
                      <Trash2 className="w-4 h-4" aria-hidden="true" />
                      Confirm Revoke Dialog
                    </Dialog.Trigger>
                    <Dialog.Content>
                      <Dialog.Header>
                        <Dialog.Title>Revoke API key &quot;siem-ingester&quot;?</Dialog.Title>
                        <Dialog.Description>
                          Active ingestion clients using this key will immediately receive 401 Unauthorized.
                        </Dialog.Description>
                      </Dialog.Header>
                      <Dialog.Footer>
                        <Dialog.Close className="rounded-md border border-line-control bg-surface-elevated px-3 py-1.5 text-sm font-medium text-ink-primary min-h-[36px]">
                          Cancel
                        </Dialog.Close>
                        <Dialog.Close
                          onClick={() =>
                            pushToast({
                              tone: 'success',
                              title: 'Sample key revocation confirmed',
                            })
                          }
                          className="rounded-md border border-status-error-border bg-status-error-bg px-3 py-1.5 text-sm font-semibold text-status-error-fg min-h-[36px]"
                        >
                          Revoke Key
                        </Dialog.Close>
                      </Dialog.Footer>
                    </Dialog.Content>
                  </Dialog>

                  <Menu>
                    <Menu.Trigger>
                      Export Options <ChevronDown className="w-4 h-4" aria-hidden="true" />
                    </Menu.Trigger>
                    <Menu.Content align="left">
                      <Menu.Item onSelect={() => pushToast({ tone: 'info', title: 'STIX 2.1 bundle queued' })}>
                        STIX 2.1 JSON
                      </Menu.Item>
                      <Menu.Item onSelect={() => pushToast({ tone: 'info', title: 'CEF log exported' })}>
                        CEF Syslog
                      </Menu.Item>
                      <Menu.Separator />
                      <Menu.Item
                        tone="danger"
                        onSelect={() => pushToast({ tone: 'warning', title: 'Purge simulation requested' })}
                      >
                        <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                        Purge Retention
                      </Menu.Item>
                    </Menu.Content>
                  </Menu>

                  <Tooltip content="Accessible tooltip opened on hover or keyboard focus">
                    <button
                      type="button"
                      className="rounded-md border border-line-control bg-surface-raised px-3 py-1.5 text-sm font-medium text-ink-primary min-h-[36px]"
                    >
                      Hover or Focus Tooltip
                    </button>
                  </Tooltip>

                  <button
                    type="button"
                    onClick={() =>
                      pushToast({
                        tone: 'success',
                        title: 'Feedback saved',
                        description: 'Recorded analyst label against INV-E014CB5E.',
                      })
                    }
                    className="inline-flex items-center gap-2 rounded-md bg-accent-fill px-3 py-1.5 text-sm font-semibold text-accent-fill-fg hover:bg-accent-fill-hover min-h-[36px]"
                  >
                    <Bell className="w-4 h-4" aria-hidden="true" />
                    Trigger Toast
                  </button>
                </Card.Body>
              </Card>
            </Section>
          </Page.Body>
        </Page.Frame>
      </main>
    </>
  );
}
