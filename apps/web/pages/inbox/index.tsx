import React, { useState, useMemo } from 'react';
import Head from 'next/head';
import {
  Inbox,
  ShieldCheck,
  AlertTriangle,
  Flame,
  AlertOctagon,
  MailWarning,
  Search,
  SlidersHorizontal,
  RefreshCw,
  Mail,
  CheckCircle,
  Filter,
  X,
  FileCheck,
  Terminal,
  Activity,
  Shield,
  Layers,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';
import { getInboxDataset } from '../../src/lib/inbox/service';
import { ThreatCategory, InboxEmail, InboxFilterState } from '../../src/lib/inbox/types';
import EmailRow from '../../src/components/inbox/EmailRow';
import EmailReadingPane from '../../src/components/inbox/EmailReadingPane';
import ThreatBadge from '../../src/components/inbox/ThreatBadge';

export default function SmartInboxPage() {
  const { data, isLoading, error, refetch, isRefetching } = useInvestigations({ pageSize: 50 });

  // Normalized dataset from live investigations
  const { emails: rawEmails, categoryCounts } = useMemo(() => {
    return getInboxDataset(data?.investigations);
  }, [data?.investigations]);

  const [readIds, setReadIds] = useState<Set<string>>(() => new Set());
  const [starOverrides, setStarOverrides] = useState<Record<string, boolean>>({});

  const emails = useMemo<InboxEmail[]>(
    () =>
      rawEmails.map((item) => ({
        ...item,
        isRead: item.isRead || readIds.has(item.id),
        isStarred: starOverrides[item.id] ?? item.isStarred,
      })),
    [rawEmails, readIds, starOverrides],
  );

  // Filter & Search State
  const [filterState, setFilterState] = useState<InboxFilterState>({
    category: 'All',
    searchQuery: '',
    sortBy: 'date-desc',
    unreadOnly: false,
    hasAttachmentOnly: false,
  });

  // Selected Email
  const [selectedEmailId, setSelectedEmailId] = useState<string | null>(null);
  const [mobileView, setMobileView] = useState<'list' | 'detail'>('list');

  // Filtered and sorted emails
  const filteredEmails = useMemo(() => {
    return emails.filter((item) => {
      // Category filter
      if (filterState.category !== 'All' && item.displayCategory !== filterState.category) {
        return false;
      }
      // Unread only filter
      if (filterState.unreadOnly && item.isRead) {
        return false;
      }
      // Attachment only filter
      if (filterState.hasAttachmentOnly && !item.hasAttachments) {
        return false;
      }
      // Search filter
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
    }).sort((a, b) => {
      if (filterState.sortBy === 'date-desc') {
        return new Date(b.date).getTime() - new Date(a.date).getTime();
      }
      if (filterState.sortBy === 'date-asc') {
        return new Date(a.date).getTime() - new Date(b.date).getTime();
      }
      if (filterState.sortBy === 'risk-desc') {
        return b.riskScore - a.riskScore;
      }
      if (filterState.sortBy === 'risk-asc') {
        return a.riskScore - b.riskScore;
      }
      return 0;
    });
  }, [emails, filterState]);

  const effectiveSelectedId = useMemo(() => {
    if (filteredEmails.length === 0) return null;
    if (selectedEmailId && filteredEmails.some((e) => e.id === selectedEmailId)) {
      return selectedEmailId;
    }
    return filteredEmails[0].id;
  }, [filteredEmails, selectedEmailId]);

  const selectedEmail = useMemo(() => {
    return emails.find((e) => e.id === effectiveSelectedId) || null;
  }, [emails, effectiveSelectedId]);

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

  const handleMarkAllRead = () => {
    setReadIds(new Set(emails.map((e) => e.id)));
  };

  const categories: Array<{ id: ThreatCategory | 'All'; label: string; icon: any; color: string; hotkey: string }> = [
    { id: 'All', label: 'All Messages', icon: Inbox, color: 'text-text-primary', hotkey: '1' },
    { id: 'Malicious', label: 'Malicious', icon: Flame, color: 'text-rose-400', hotkey: '2' },
    { id: 'Phishing', label: 'Phishing', icon: AlertOctagon, color: 'text-orange-400', hotkey: '3' },
    { id: 'Suspicious', label: 'Suspicious', icon: AlertTriangle, color: 'text-amber-400', hotkey: '4' },
    { id: 'Spam', label: 'Spam', icon: MailWarning, color: 'text-yellow-400', hotkey: '5' },
    { id: 'Safe', label: 'Clean / Safe', icon: ShieldCheck, color: 'text-emerald-400', hotkey: '6' },
  ];

  const hasActiveFilters =
    filterState.category !== 'All' ||
    filterState.searchQuery !== '' ||
    filterState.unreadOnly ||
    filterState.hasAttachmentOnly;

  return (
    <AppShell>
      <Head>
        <title>Smart Inbox &amp; Threat Interceptor — SENTINEL</title>
      </Head>

      <div className="flex flex-col h-[calc(100vh-53px)] bg-bg-primary overflow-hidden font-sans">
        {/* Workspace Top Header Bar */}
        <header className="flex items-center justify-between px-4 md:px-6 py-2.5 border-b border-border-default/80 bg-bg-secondary/80 flex-shrink-0 font-mono text-xs">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2">
              <span className="text-accent-cyan font-bold">STREAM // INBOX-INTERCEPTOR</span>
              <span className="text-border-strong hidden sm:inline">•</span>
              <span className="text-text-muted hidden sm:inline">LIVE TENANT QUEUE</span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => refetch()}
              disabled={isLoading || isRefetching}
              className="px-2.5 py-1 rounded border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-secondary hover:text-text-primary transition-colors text-xs flex items-center gap-1.5"
              title="Refresh queue"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isRefetching ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>

            <button
              type="button"
              onClick={handleMarkAllRead}
              className="px-2.5 py-1 rounded border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-secondary hover:text-text-primary transition-colors text-xs flex items-center gap-1.5"
              title="Mark all as read"
            >
              <FileCheck className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Mark Read</span>
            </button>
          </div>
        </header>

        {/* 3-Region Responsive Workspace */}
        <div className="flex-1 flex overflow-hidden">
          {/* Left Region: Category Filter Navigation Rail (Desktop) */}
          <nav
            aria-label="Email category filters"
            className="hidden xl:flex flex-col w-60 border-r border-border-default/80 bg-bg-secondary/40 p-3 space-y-1 flex-shrink-0 select-none overflow-y-auto font-mono text-xs"
          >
            <p className="eyebrow px-3 py-1.5 text-[9px] text-text-muted">CLASSIFICATION QUEUE</p>
            {categories.map((cat) => {
              const Icon = cat.icon;
              const count = categoryCounts[cat.id] ?? 0;
              const isSelected = filterState.category === cat.id;

              return (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => setFilterState((prev) => ({ ...prev, category: cat.id }))}
                  className={`w-full flex items-center justify-between px-3 py-2 rounded text-xs transition-all ${
                    isSelected
                      ? 'bg-accent-cyan/10 text-accent-cyan font-bold border border-accent-cyan/30'
                      : 'text-text-secondary hover:bg-bg-tertiary hover:text-text-primary border border-transparent'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`w-3.5 h-3.5 flex-shrink-0 ${cat.color}`} />
                    <span className="truncate">{cat.label}</span>
                  </div>
                  <div className="flex items-center gap-1.5 flex-shrink-0">
                    <span
                      className={`text-[10px] px-1.5 py-0.2 rounded font-mono ${
                        isSelected
                          ? 'bg-accent-cyan text-bg-primary font-bold'
                          : 'text-text-muted bg-bg-primary border border-border-default'
                      }`}
                    >
                      {count}
                    </span>
                    <span className="text-[9px] text-text-muted/60 opacity-60">
                      {cat.hotkey}
                    </span>
                  </div>
                </button>
              );
            })}

            {/* Bottom Threat Proportions Widget */}
            <div className="pt-4 mt-auto border-t border-border-default/80 px-2 space-y-2">
              <div className="flex items-center justify-between text-[10px] text-text-muted">
                <span>THREAT SPECTRUM</span>
                <span className="text-accent-cyan">{emails.length} TOTAL</span>
              </div>
              <div className="h-1.5 w-full bg-bg-primary rounded-full overflow-hidden flex">
                {emails.length > 0 && (
                  <>
                    <div
                      className="h-full bg-rose-500"
                      style={{ width: `${(categoryCounts.Malicious / emails.length) * 100}%` }}
                      title={`Malicious: ${categoryCounts.Malicious}`}
                    />
                    <div
                      className="h-full bg-orange-500"
                      style={{ width: `${(categoryCounts.Phishing / emails.length) * 100}%` }}
                      title={`Phishing: ${categoryCounts.Phishing}`}
                    />
                    <div
                      className="h-full bg-amber-500"
                      style={{ width: `${(categoryCounts.Suspicious / emails.length) * 100}%` }}
                      title={`Suspicious: ${categoryCounts.Suspicious}`}
                    />
                    <div
                      className="h-full bg-yellow-500"
                      style={{ width: `${(categoryCounts.Spam / emails.length) * 100}%` }}
                      title={`Spam: ${categoryCounts.Spam}`}
                    />
                    <div
                      className="h-full bg-emerald-500"
                      style={{ width: `${(categoryCounts.Safe / emails.length) * 100}%` }}
                      title={`Safe: ${categoryCounts.Safe}`}
                    />
                  </>
                )}
              </div>
              <div className="p-2 rounded border border-border-default/70 bg-bg-primary/60 text-[10px] text-text-muted leading-relaxed font-sans">
                <strong className="text-text-secondary block font-mono text-[9px] uppercase">Deterministic Truth</strong>
                Header validation, SPF/DKIM crypto, and Brain ML signals determine verdict.
              </div>
            </div>
          </nav>

          {/* Middle Region: Search, Filter, & Email Stream */}
          <div
            className={`flex flex-col w-full lg:w-[420px] xl:w-[460px] border-r border-border-default/80 bg-bg-secondary flex-shrink-0 ${
              mobileView === 'detail' ? 'hidden lg:flex' : 'flex'
            }`}
          >
            {/* Search & Filter Header */}
            <div className="p-3 border-b border-border-default/80 bg-bg-primary/50 space-y-2.5 flex-shrink-0">
              <div className="relative">
                <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-text-muted" />
                <input
                  type="text"
                  placeholder="Filter subject, sender, or keyword…"
                  value={filterState.searchQuery}
                  onChange={(e) =>
                    setFilterState((prev) => ({ ...prev, searchQuery: e.target.value }))
                  }
                  className="w-full pl-9 pr-8 py-1.5 text-xs rounded bg-bg-secondary border border-border-default text-text-primary placeholder:text-text-muted focus:outline-none focus:border-accent-cyan font-mono"
                />
                {filterState.searchQuery && (
                  <button
                    type="button"
                    onClick={() => setFilterState((prev) => ({ ...prev, searchQuery: '' }))}
                    className="absolute right-2.5 top-2.5 text-text-muted hover:text-text-primary"
                    aria-label="Clear search"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>

              {/* Horizontal Category pills for tablet / mobile view */}
              <div className="flex xl:hidden items-center gap-1.5 overflow-x-auto pb-1 no-scrollbar text-xs font-mono">
                {categories.map((cat) => {
                  const isSelected = filterState.category === cat.id;
                  const count = categoryCounts[cat.id] ?? 0;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => setFilterState((prev) => ({ ...prev, category: cat.id }))}
                      className={`whitespace-nowrap px-2.5 py-1 rounded text-[10px] font-medium border flex items-center gap-1.5 flex-shrink-0 ${
                        isSelected
                          ? 'bg-accent-cyan/15 text-accent-cyan border-accent-cyan/40 font-bold'
                          : 'bg-bg-secondary text-text-secondary border-border-default hover:text-text-primary'
                      }`}
                    >
                      <span>{cat.label}</span>
                      <span className="text-[9px] text-text-muted">({count})</span>
                    </button>
                  );
                })}
              </div>

              {/* Sorting & Quick Filter Toggles */}
              <div className="flex items-center justify-between text-[11px] font-mono text-text-muted">
                <div className="flex items-center gap-3">
                  <label className="flex items-center gap-1.5 cursor-pointer hover:text-text-secondary">
                    <input
                      type="checkbox"
                      checked={filterState.unreadOnly}
                      onChange={(e) =>
                        setFilterState((prev) => ({ ...prev, unreadOnly: e.target.checked }))
                      }
                      className="rounded border-border-strong bg-bg-tertiary text-accent-cyan focus:ring-0"
                    />
                    <span>Unread</span>
                  </label>

                  <label className="flex items-center gap-1.5 cursor-pointer hover:text-text-secondary">
                    <input
                      type="checkbox"
                      checked={filterState.hasAttachmentOnly}
                      onChange={(e) =>
                        setFilterState((prev) => ({ ...prev, hasAttachmentOnly: e.target.checked }))
                      }
                      className="rounded border-border-strong bg-bg-tertiary text-accent-cyan focus:ring-0"
                    />
                    <span>Has File</span>
                  </label>
                </div>

                <div className="flex items-center gap-1.5">
                  <span className="text-[10px] uppercase text-text-muted">Sort:</span>
                  <select
                    value={filterState.sortBy}
                    onChange={(e) =>
                      setFilterState((prev) => ({ ...prev, sortBy: e.target.value as any }))
                    }
                    className="bg-transparent text-text-secondary text-[11px] focus:outline-none cursor-pointer font-mono"
                  >
                    <option value="date-desc">Newest</option>
                    <option value="date-asc">Oldest</option>
                    <option value="risk-desc">Risk (High &rarr; Low)</option>
                    <option value="risk-asc">Risk (Low &rarr; High)</option>
                  </select>
                </div>
              </div>
            </div>

            {/* Email Stream List Content */}
            <div className="flex-1 overflow-y-auto divide-y divide-border-default/50" role="listbox" aria-label="Inbox emails">
              {filteredEmails.length === 0 ? (
                <div className="p-8 text-center text-text-muted space-y-3 font-mono">
                  <Mail className="w-8 h-8 mx-auto text-text-muted opacity-40" />
                  <div>
                    <h3 className="text-xs font-semibold text-text-primary uppercase tracking-wider">No matching artifacts</h3>
                    <p className="text-[11px] text-text-muted mt-1 font-sans">
                      {hasActiveFilters
                        ? 'Active category or search filters yielded 0 results.'
                        : 'No pending security incidents in this queue.'}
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
                      className="px-3 py-1.5 text-xs rounded bg-bg-tertiary hover:bg-bg-hover text-text-primary border border-border-default font-mono"
                    >
                      Clear Active Filters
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

          {/* Right Region: Selected Forensic Reading Workbench */}
          <div
            className={`flex-1 flex flex-col bg-bg-secondary min-w-0 ${
              mobileView === 'list' ? 'hidden lg:flex' : 'flex'
            }`}
          >
            {selectedEmail ? (
              <EmailReadingPane
                email={selectedEmail}
                onBack={() => setMobileView('list')}
              />
            ) : (
              <div className="flex-1 flex items-center justify-center p-8 text-center text-text-muted font-mono">
                <div className="max-w-sm space-y-2">
                  <Mail className="w-8 h-8 mx-auto text-text-muted opacity-40" />
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-text-primary">No Artifact Selected</h3>
                  <p className="text-[11px] font-sans text-text-muted">Select an email artifact from the queue stream to inspect forensic findings, cryptographic headers, and sandbox preview.</p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
