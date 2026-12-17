import React, { useMemo, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import {
  AlertOctagon,
  AlertTriangle,
  FileCheck,
  FileUp,
  Flame,
  Inbox,
  Mail,
  MailWarning,
  Plug,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import ErrorState from '../../src/components/ErrorState';
import EmailReadingPane from '../../src/components/inbox/EmailReadingPane';
import EmailRow from '../../src/components/inbox/EmailRow';
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { Chip } from '../../src/components/ui/Chip';
import { Page } from '../../src/components/ui/Page';
import { Skeleton } from '../../src/components/ui/Skeleton';
import { cn } from '../../src/components/ui/cn';
import { ApiError } from '../../src/lib/api/client';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { useConnectorsHealth, useInvestigations } from '../../src/lib/hooks/useInvestigation';
import { getInboxDataset } from '../../src/lib/inbox/service';
import type { InboxEmail, InboxFilterState, ThreatCategory } from '../../src/lib/inbox/types';

export default function SmartInboxPage() {
  const { hasPermission } = useAuth();
  const canReadConnectors = hasPermission('connectors:read');
  const canManageConnectors = hasPermission('connectors:manage');
  const canCreate = hasPermission('investigations:create');

  const { data, isLoading, error, refetch, isRefetching } = useInvestigations(
    { pageSize: 50, sortBy: 'created_at', sortOrder: 'desc' },
    { refetchInterval: 30_000, refetchOnWindowFocus: true },
  );
  const connectorsQuery = useConnectorsHealth(canReadConnectors, 60_000);

  const { emails: rawEmails, categoryCounts } = useMemo(
    () => getInboxDataset(data?.investigations),
    [data?.investigations],
  );

  const [readIds, setReadIds] = useState<Set<string>>(() => new Set());
  const [starOverrides, setStarOverrides] = useState<Record<string, boolean>>({});
  const [filterState, setFilterState] = useState<InboxFilterState>({
    category: 'All',
    searchQuery: '',
    sortBy: 'date-desc',
    unreadOnly: false,
    hasAttachmentOnly: false,
  });
  const [selectedEmailId, setSelectedEmailId] = useState<string | null>(null);
  const [mobileView, setMobileView] = useState<'list' | 'detail'>('list');

  const emails = useMemo<InboxEmail[]>(
    () =>
      rawEmails.map((item) => ({
        ...item,
        isRead: item.isRead || readIds.has(item.id),
        isStarred: starOverrides[item.id] ?? item.isStarred,
      })),
    [rawEmails, readIds, starOverrides],
  );

  const filteredEmails = useMemo(() => {
    return emails
      .filter((item) => {
        if (filterState.category !== 'All' && item.displayCategory !== filterState.category) return false;
        if (filterState.unreadOnly && item.isRead) return false;
        if (filterState.hasAttachmentOnly && !item.hasAttachments) return false;
        if (filterState.searchQuery.trim()) {
          const q = filterState.searchQuery.toLowerCase();
          const matches =
            item.subject.toLowerCase().includes(q) ||
            item.senderName.toLowerCase().includes(q) ||
            item.senderAddress.toLowerCase().includes(q) ||
            item.bodyText.toLowerCase().includes(q);
          if (!matches) return false;
        }
        return true;
      })
      .sort((a, b) => {
        if (filterState.sortBy === 'date-desc') return new Date(b.date).getTime() - new Date(a.date).getTime();
        if (filterState.sortBy === 'date-asc') return new Date(a.date).getTime() - new Date(b.date).getTime();
        if (filterState.sortBy === 'risk-desc') return b.riskScore - a.riskScore;
        if (filterState.sortBy === 'risk-asc') return a.riskScore - b.riskScore;
        return 0;
      });
  }, [emails, filterState]);

  const effectiveSelectedId = useMemo(() => {
    if (filteredEmails.length === 0) return null;
    if (selectedEmailId && filteredEmails.some((e) => e.id === selectedEmailId)) return selectedEmailId;
    return filteredEmails[0].id;
  }, [filteredEmails, selectedEmailId]);

  const selectedEmail = useMemo(
    () => emails.find((e) => e.id === effectiveSelectedId) || null,
    [emails, effectiveSelectedId],
  );

  const handleSelectEmail = (email: InboxEmail) => {
    setSelectedEmailId(email.id);
    setMobileView('detail');
    if (!email.isRead) {
      setReadIds((prev) => {
        const next = new Set(prev);
        next.add(email.id);
        return next;
      });
    }
  };

  const handleToggleStar = (e: React.MouseEvent, email: InboxEmail) => {
    e.stopPropagation();
    setStarOverrides((prev) => ({
      ...prev,
      [email.id]: !(prev[email.id] ?? email.isStarred),
    }));
  };

  const categories: Array<{
    id: ThreatCategory | 'All';
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    color: string;
  }> = [
    { id: 'All', label: 'All Messages', icon: Inbox, color: 'text-ink-primary' },
    { id: 'Malicious', label: 'Malicious', icon: Flame, color: 'text-verdict-malicious-fg' },
    { id: 'Phishing', label: 'Phishing', icon: AlertOctagon, color: 'text-verdict-phishing-fg' },
    { id: 'Suspicious', label: 'Suspicious', icon: AlertTriangle, color: 'text-verdict-suspicious-fg' },
    { id: 'Spam', label: 'Spam', icon: MailWarning, color: 'text-status-warning-fg' },
    { id: 'Safe', label: 'Safe', icon: ShieldCheck, color: 'text-verdict-benign-fg' },
  ];

  const hasActiveFilters =
    filterState.category !== 'All' ||
    filterState.searchQuery !== '' ||
    filterState.unreadOnly ||
    filterState.hasAttachmentOnly;

  const apiErr = error instanceof ApiError ? error : null;
  const connErrMsg =
    connectorsQuery.error instanceof Error ? connectorsQuery.error.message : 'Unable to query connectors';

  return (
    <AppShell routeLabel="Smart Inbox">
      <Head>
        <title>Smart Inbox — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="Smart Inbox"
          description="Mailbox triage workbench grouped by verdict classification and connector intake health."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void refetch()}
                disabled={isLoading || isRefetching}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
              >
                <RefreshCw
                  className={cn('w-3.5 h-3.5', (isLoading || isRefetching) && 'motion-safe:animate-spin text-accent')}
                  aria-hidden="true"
                />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                onClick={() => setReadIds(new Set(emails.map((e) => e.id)))}
                disabled={emails.length === 0}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors disabled:opacity-50"
              >
                <FileCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Mark all read</span>
              </button>
            </div>
          }
        />

        {/* Role-honest Connector Health Bar */}
        <Card>
          <Card.Body className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
              <Plug className="w-4 h-4 text-ink-muted shrink-0" aria-hidden="true" />
              <span className="font-medium text-ink-primary whitespace-nowrap">Connector intake:</span>
              {!canReadConnectors ? (
                <span className="text-ink-muted">
                  Unavailable — requires admin permission (<code className="font-mono">connectors:read</code>)
                </span>
              ) : connectorsQuery.isLoading ? (
                <Skeleton className="h-4 w-44" />
              ) : connectorsQuery.error || !connectorsQuery.data ? (
                <span className="text-status-warning-fg">Unavailable — {connErrMsg}</span>
              ) : connectorsQuery.data.total === 0 ? (
                <span className="text-ink-secondary">
                  No mailbox connectors configured; messages originate from uploads or CLI.
                </span>
              ) : (
                (() => {
                  const active = connectorsQuery.data.items.filter((c) => c.enabled);
                  const failing = connectorsQuery.data.items.filter((c) => (c.consecutive_failures ?? 0) > 0);
                  return (
                    <span className="flex flex-wrap items-center gap-2">
                      <Chip
                        label={`${active.length}/${connectorsQuery.data.total} active`}
                        tone={failing.length > 0 ? 'warning' : active.length > 0 ? 'pass' : 'neutral'}
                      />
                      {failing.length > 0 && (
                        <span className="text-verdict-malicious-fg">
                          {failing.length} reporting sync failures
                        </span>
                      )}
                    </span>
                  );
                })()
              )}
            </div>

            {canManageConnectors && (
              <Link href="/admin" className="text-xs font-medium text-accent hover:underline">
                Configure mailbox source →
              </Link>
            )}
          </Card.Body>
        </Card>

        <Page.Body>
          {error ? (
            <Card>
              <ErrorState
                title="Unable to load Smart Inbox"
                message={error.message}
                code={apiErr?.code}
                requestId={apiErr?.requestId}
                onRetry={() => void refetch()}
              />
            </Card>
          ) : isLoading ? (
            <Card>
              <Card.Body className="grid lg:grid-cols-12 gap-4">
                <div className="lg:col-span-5 space-y-2.5">
                  <Skeleton className="h-9 w-full" />
                  <Skeleton className="h-20 w-full" />
                  <Skeleton className="h-20 w-full" />
                  <Skeleton className="h-20 w-full" />
                </div>
                <div className="lg:col-span-7 space-y-3">
                  <Skeleton className="h-10 w-2/3" />
                  <Skeleton className="h-64 w-full" />
                </div>
              </Card.Body>
            </Card>
          ) : emails.length === 0 ? (
            <Card>
              <Card.Body className="p-8 sm:p-10 text-center space-y-4">
                <div className="w-11 h-11 rounded-lg bg-accent/15 border border-accent/30 text-accent flex items-center justify-center mx-auto">
                  <Inbox className="w-5 h-5" aria-hidden="true" />
                </div>
                <div className="max-w-md mx-auto space-y-1.5">
                  <h2 className="text-lg font-semibold text-ink-primary">Your triage inbox is empty</h2>
                  <p className="text-sm text-ink-secondary">
                    Connect a read-only Microsoft 365, Gmail, or IMAP mailbox source, or upload raw email files to inspect authentication headers and verdict signals here.
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
                  {canManageConnectors && (
                    <Link
                      href="/admin"
                      className="inline-flex items-center gap-2 min-h-[38px] px-4 py-1.5 rounded-md border border-line-control bg-surface-elevated text-sm font-medium text-ink-primary hover:bg-surface-raised transition-colors"
                    >
                      <Plug className="w-4 h-4" aria-hidden="true" />
                      <span>Connect a mailbox source</span>
                    </Link>
                  )}
                  {canCreate && (
                    <Link
                      href="/investigations/new"
                      className="inline-flex items-center gap-2 min-h-[38px] px-4 py-1.5 rounded-md bg-accent text-accent-fg text-sm font-semibold hover:bg-accent-hover transition-colors"
                    >
                      <FileUp className="w-4 h-4" aria-hidden="true" />
                      <span>Upload email</span>
                    </Link>
                  )}
                </div>
              </Card.Body>
            </Card>
          ) : (
            <div className="space-y-4">
              {/* Verdict Category Filter Bar */}
              <nav aria-label="Inbox verdict categories" className="flex flex-wrap items-center gap-1.5">
                {categories.map((cat) => {
                  const Icon = cat.icon;
                  const count = categoryCounts[cat.id] ?? 0;
                  const isSelected = filterState.category === cat.id;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => setFilterState((prev) => ({ ...prev, category: cat.id }))}
                      aria-pressed={isSelected}
                      className={cn(
                        'inline-flex items-center gap-2 px-3 min-h-[36px] rounded-md border text-xs font-medium transition-colors',
                        isSelected
                          ? 'bg-accent/15 text-accent border-accent/40 font-semibold'
                          : 'bg-surface-raised text-ink-secondary border-line-subtle hover:text-ink-primary hover:bg-surface-elevated',
                      )}
                    >
                      <Icon className={cn('w-3.5 h-3.5 shrink-0', cat.color)} aria-hidden="true" />
                      <span>{cat.label}</span>
                      <span className="font-mono tabular-nums text-xs text-ink-muted">({count})</span>
                    </button>
                  );
                })}
              </nav>

              {/* Split List + Reading Workbench */}
              <div className="rounded-lg border border-line-subtle bg-surface-raised overflow-hidden grid grid-cols-1 lg:grid-cols-12 min-h-[600px]">
                {/* Message List Column */}
                <div
                  className={cn(
                    'lg:col-span-5 xl:col-span-4 border-b lg:border-b-0 lg:border-r border-line-subtle flex flex-col bg-surface-raised',
                    mobileView === 'detail' ? 'hidden lg:flex' : 'flex',
                  )}
                >
                  <div className="p-3 border-b border-line-subtle bg-surface-elevated space-y-2.5 shrink-0">
                    <div className="relative">
                      <Search
                        className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-ink-muted pointer-events-none"
                        aria-hidden="true"
                      />
                      <label htmlFor="inbox-search" className="sr-only">
                        Filter inbox messages
                      </label>
                      <input
                        id="inbox-search"
                        type="search"
                        placeholder="Filter subject, sender, or keyword..."
                        value={filterState.searchQuery}
                        onChange={(e) =>
                          setFilterState((prev) => ({ ...prev, searchQuery: e.target.value }))
                        }
                        className="w-full min-h-[36px] pl-9 pr-8 py-1.5 text-xs rounded-md bg-surface-inset border border-line-control text-ink-primary placeholder:text-ink-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
                      />
                      {filterState.searchQuery && (
                        <button
                          type="button"
                          onClick={() => setFilterState((prev) => ({ ...prev, searchQuery: '' }))}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-ink-muted hover:text-ink-primary"
                          aria-label="Clear search"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-secondary">
                      <div className="flex items-center gap-3">
                        <label className="inline-flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={filterState.unreadOnly}
                            onChange={(e) =>
                              setFilterState((prev) => ({ ...prev, unreadOnly: e.target.checked }))
                            }
                            className="h-3.5 w-3.5 rounded border-line-control bg-surface-inset text-accent"
                          />
                          <span>Unread</span>
                        </label>
                        <label className="inline-flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={filterState.hasAttachmentOnly}
                            onChange={(e) =>
                              setFilterState((prev) => ({ ...prev, hasAttachmentOnly: e.target.checked }))
                            }
                            className="h-3.5 w-3.5 rounded border-line-control bg-surface-inset text-accent"
                          />
                          <span>Has file</span>
                        </label>
                      </div>

                      <div className="flex items-center gap-1.5">
                        <label htmlFor="inbox-sort" className="text-ink-muted">
                          Sort:
                        </label>
                        <select
                          id="inbox-sort"
                          value={filterState.sortBy}
                          onChange={(e) =>
                            setFilterState((prev) => ({
                              ...prev,
                              sortBy: e.target.value as InboxFilterState['sortBy'],
                            }))
                          }
                          className="rounded border border-line-control bg-surface-inset px-2 py-1 text-xs text-ink-primary"
                        >
                          <option value="date-desc">Newest</option>
                          <option value="date-asc">Oldest</option>
                          <option value="risk-desc">Risk (high to low)</option>
                          <option value="risk-asc">Risk (low to high)</option>
                        </select>
                      </div>
                    </div>
                  </div>

                  <div className="flex-1 overflow-y-auto max-h-[640px]" role="region" aria-label="Inbox emails">
                    {filteredEmails.length === 0 ? (
                      <div className="p-8 text-center space-y-3">
                        <Mail className="w-7 h-7 mx-auto text-ink-muted" aria-hidden="true" />
                        <div className="space-y-1">
                          <h3 className="text-sm font-semibold text-ink-primary">No matching messages</h3>
                          <p className="text-xs text-ink-secondary">
                            No messages match the current verdict or search filters.
                          </p>
                        </div>
                        {hasActiveFilters && (
                          <button
                            type="button"
                            onClick={() =>
                              setFilterState({
                                category: 'All',
                                searchQuery: '',
                                sortBy: 'date-desc',
                                unreadOnly: false,
                                hasAttachmentOnly: false,
                              })
                            }
                            className="min-h-[34px] px-3 py-1 text-xs rounded-md bg-surface-elevated border border-line-control text-ink-primary font-medium hover:bg-surface-inset"
                          >
                            Clear filters
                          </button>
                        )}
                      </div>
                    ) : (
                      filteredEmails.map((email) => (
                        <EmailRow
                          key={email.id}
                          email={email}
                          isSelected={email.id === effectiveSelectedId}
                          onSelect={handleSelectEmail}
                          onToggleStar={handleToggleStar}
                        />
                      ))
                    )}
                  </div>
                </div>

                {/* Reading Pane Column */}
                <div
                  className={cn(
                    'lg:col-span-7 xl:col-span-8 flex flex-col min-w-0 bg-surface-raised',
                    mobileView === 'list' ? 'hidden lg:flex' : 'flex',
                  )}
                >
                  {selectedEmail ? (
                    <EmailReadingPane email={selectedEmail} onBack={() => setMobileView('list')} />
                  ) : (
                    <div className="flex-1 flex items-center justify-center p-8 text-center">
                      <div className="max-w-sm space-y-2">
                        <Mail className="w-8 h-8 mx-auto text-ink-muted" aria-hidden="true" />
                        <h3 className="text-sm font-semibold text-ink-primary">No message selected</h3>
                        <p className="text-xs text-ink-secondary">
                          Select a message from the list to inspect headers, rule signals, indicators, and the sandboxed preview.
                        </p>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <Banner tone="info">
                <span className="text-xs text-ink-secondary">
                  Note: Smart Inbox hydrates attachment, indicator, and header details lazily when you open a message (<code className="font-mono">API_GAPS.md</code>).
                </span>
              </Banner>
            </div>
          )}
        </Page.Body>
      </Page.Frame>
    </AppShell>
  );
}
