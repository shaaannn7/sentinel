import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useRouter } from 'next/router';
import { useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Brain,
  FileSearch,
  Inbox,
  LayoutDashboard,
  Radar,
  Search,
  Settings,
  Shield,
  Upload,
  X,
} from 'lucide-react';
import { api } from '../../lib/api/client';
import type { Indicator, InvestigationDetail, InvestigationSummary } from '../../lib/api/types';
import { defangObservable, type ObservableKind } from '../../lib/utils/security';
import { VerdictBadge } from '../ui/VerdictBadge';
import { KeyboardHint } from '../ui/KeyboardHint';
import { cn } from '../ui/cn';

export interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  hasPermission: (perm: string) => boolean;
  returnFocusTo?: React.RefObject<HTMLElement>;
}

interface PaletteEntry {
  id: string;
  group: 'Recent' | 'Investigations' | 'Indicators' | 'Actions';
  label: string;
  secondary?: string;
  href: string;
  verdict?: InvestigationSummary['verdict'];
  riskScore?: number;
  shortcut?: string;
  icon: React.ComponentType<{ className?: string }>;
}

function toObservableKind(type: string): ObservableKind {
  const lower = type.toLowerCase();
  if (lower.includes('url')) return 'url';
  if (lower.includes('ip')) return 'ip';
  if (lower.includes('email') || lower.includes('sender')) return 'email';
  return 'domain';
}

export function CommandPalette({ open, onOpenChange, hasPermission, returnFocusTo }: CommandPaletteProps) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<InvestigationSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);

  const inputRef = useRef<HTMLInputElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const listboxId = useId();

  useEffect(() => {
    if (!open) return;
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const explicitReturnEl = returnFocusTo?.current || null;
    const raf = window.requestAnimationFrame(() => inputRef.current?.focus());

    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    return () => {
      window.cancelAnimationFrame(raf);
      document.body.style.overflow = prevOverflow;
      const target = explicitReturnEl || previousFocusRef.current;
      window.requestAnimationFrame(() => target?.focus?.());
    };
  }, [open, returnFocusTo]);

  useEffect(() => {
    if (!open) return;

    const controller = new AbortController();
    const delayMs = query.trim() ? 200 : 0;

    const timer = window.setTimeout(() => {
      setLoading(true);
      api.investigations
        .list({ pageSize: 25 }, { signal: controller.signal })
        .then((res) => {
          if (!controller.signal.aborted) {
            setResults(res.investigations || []);
          }
        })
        .catch(() => {
          if (!controller.signal.aborted) {
            setResults([]);
          }
        })
        .finally(() => {
          if (!controller.signal.aborted) {
            setLoading(false);
          }
        });
    }, delayMs);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [open, query]);

  const entries = useMemo<PaletteEntry[]>(() => {
    const trimmed = query.trim().toLowerCase();
    const list: PaletteEntry[] = [];

    // 1. Investigations (Recent when empty; matched by subject/sender/ID/verdict when searching)
    const matchedInvestigations = trimmed
      ? results.filter(
          (inv) =>
            inv.subject.toLowerCase().includes(trimmed) ||
            inv.sender.toLowerCase().includes(trimmed) ||
            inv.externalId.toLowerCase().includes(trimmed) ||
            inv.id.toLowerCase().includes(trimmed) ||
            inv.verdict.toLowerCase().includes(trimmed) ||
            inv.summary.toLowerCase().includes(trimmed),
        )
      : results;

    for (const inv of matchedInvestigations.slice(0, trimmed ? 6 : 4)) {
      list.push({
        id: `inv-${inv.id}`,
        group: trimmed ? 'Investigations' : 'Recent',
        label: inv.subject || inv.externalId,
        secondary: `${inv.externalId} · ${defangObservable(inv.sender || 'unknown', 'email')}`,
        href: `/investigations/${encodeURIComponent(inv.id)}/overview`,
        verdict: inv.verdict,
        riskScore: inv.riskScore,
        icon: FileSearch,
      });
    }

    // 2. Cached extracted Indicators (IOCs) matching query or recent sender domains
    const seenIndicators = new Set<string>();
    const cachedDetails = queryClient.getQueriesData<InvestigationDetail>({ queryKey: ['investigation'] });
    for (const [, detail] of cachedDetails) {
      if (!detail || !detail.artifact || !Array.isArray(detail.artifact.indicators)) continue;
      for (const ind of detail.artifact.indicators as Indicator[]) {
        const hay = `${ind.value} ${ind.type}`.toLowerCase();
        if (trimmed && !hay.includes(trimmed)) continue;
        const key = `${ind.type}:${ind.value}`;
        if (seenIndicators.has(key)) continue;
        seenIndicators.add(key);
        const safeValue = defangObservable(ind.value, toObservableKind(ind.type));
        list.push({
          id: `ind-${detail.id}-${ind.id}`,
          group: 'Indicators',
          label: safeValue,
          secondary: `${ind.type.toUpperCase()} · ${detail.externalId}`,
          href: `/investigations/${encodeURIComponent(detail.id)}/indicators`,
          icon: Radar,
        });
        if (seenIndicators.size >= 5) break;
      }
      if (seenIndicators.size >= 5) break;
    }

    // 3. Actions & Destination Views (filtered by RBAC permissions)
    const actions: PaletteEntry[] = [
      ...(trimmed
        ? [
            {
              id: 'action-search-iocs',
              group: 'Actions' as const,
              label: `Search threat indicators for "${query.trim()}"`,
              secondary: 'Threat Indicators index',
              href: `/indicators?q=${encodeURIComponent(query.trim())}`,
              icon: Radar,
            },
          ]
        : []),
      {
        id: 'action-queue',
        group: 'Actions',
        label: 'Go to Queue',
        secondary: 'View filtered email investigations',
        href: '/investigations',
        shortcut: 'g i',
        icon: FileSearch,
      },
      ...(hasPermission('investigations:create')
        ? [
            {
              id: 'action-upload',
              group: 'Actions' as const,
              label: 'Upload email',
              secondary: 'Analyze a .eml or .msg file',
              href: '/investigations/new',
              shortcut: 'u',
              icon: Upload,
            },
          ]
        : []),
      {
        id: 'action-overview',
        group: 'Actions',
        label: 'Go to Overview',
        secondary: 'Attention summary and recent triage',
        href: '/',
        shortcut: 'g o',
        icon: LayoutDashboard,
      },
      {
        id: 'action-inbox',
        group: 'Actions',
        label: 'Open Smart Inbox',
        href: '/inbox',
        icon: Inbox,
      },
      {
        id: 'action-indicators',
        group: 'Actions',
        label: 'Open Threat Indicators',
        href: '/indicators',
        icon: Radar,
      },
      {
        id: 'action-reports',
        group: 'Actions',
        label: 'Open Security Reports',
        href: '/reports',
        icon: Activity,
      },
      {
        id: 'action-brain',
        group: 'Actions',
        label: 'Open Brain & Drift',
        href: '/brain',
        icon: Brain,
      },
      ...(hasPermission('tenant:settings') || hasPermission('users:manage') || hasPermission('keys:manage')
        ? [
            {
              id: 'action-admin',
              group: 'Actions' as const,
              label: 'Open Admin Console',
              href: '/admin',
              icon: Shield,
            },
          ]
        : []),
      ...(hasPermission('investigations:create') || hasPermission('tenant:settings') || hasPermission('keys:manage')
        ? [
            {
              id: 'action-workspace',
              group: 'Actions' as const,
              label: 'Open Workspace Settings',
              href: '/settings',
              icon: Settings,
            },
          ]
        : []),
    ];

    const filteredActions = trimmed
      ? actions.filter(
          (act) =>
            act.id === 'action-search-iocs' ||
            act.label.toLowerCase().includes(trimmed) ||
            (act.secondary?.toLowerCase().includes(trimmed) ?? false),
        )
      : actions.slice(0, 6);

    list.push(...filteredActions);
    return list;
  }, [hasPermission, query, queryClient, results]);

  const closePalette = () => {
    setQuery('');
    setActiveIndex(0);
    onOpenChange(false);
  };

  const clampedActiveIndex = entries.length === 0 ? 0 : Math.min(activeIndex, entries.length - 1);

  const grouped = useMemo(() => {
    const order: Array<PaletteEntry['group']> = ['Recent', 'Investigations', 'Indicators', 'Actions'];
    return order
      .map((group) => ({
        group,
        items: entries
          .map((item, idx) => ({ item, idx }))
          .filter(({ item }) => item.group === group),
      }))
      .filter((section) => section.items.length > 0);
  }, [entries]);

  const activateEntry = (entry: PaletteEntry | undefined) => {
    if (!entry) return;
    closePalette();
    void router.push(entry.href);
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closePalette();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (entries.length > 0) setActiveIndex((clampedActiveIndex + 1) % entries.length);
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (entries.length > 0) setActiveIndex((clampedActiveIndex - 1 + entries.length) % entries.length);
      return;
    }
    if (e.key === 'Home') {
      e.preventDefault();
      setActiveIndex(0);
      return;
    }
    if (e.key === 'End') {
      e.preventDefault();
      if (entries.length > 0) setActiveIndex(entries.length - 1);
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      activateEntry(entries[clampedActiveIndex]);
    }
  };

  if (!open) return null;

  const activeEntry = entries[clampedActiveIndex];

  return (
    <div
      className="fixed inset-0 z-dialog bg-surface/80 backdrop-blur-sm flex items-start justify-center p-4 sm:pt-20"
      onClick={closePalette}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
        className="w-full max-w-2xl rounded-lg border border-line-default bg-surface-raised shadow-modal overflow-hidden sentinel-enter-panel"
      >
        <h2 id={titleId} className="sr-only">
          Search investigations, indicators, and navigation actions
        </h2>

        <div className="flex items-center gap-3 px-4 h-14 border-b border-line-subtle bg-surface-raised">
          <Search className="w-4 h-4 text-ink-muted shrink-0" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-activedescendant={activeEntry ? activeEntry.id : undefined}
            aria-autocomplete="list"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Search investigations, senders, IDs, indicators, or jump to a page…"
            className="flex-1 min-w-0 bg-transparent text-sm text-ink-primary placeholder:text-ink-muted focus:outline-none"
          />
          {query && (
            <button
              type="button"
              onClick={() => {
                setQuery('');
                setActiveIndex(0);
              }}
              aria-label="Clear search query"
              className="inline-flex items-center justify-center min-w-[32px] min-h-[32px] rounded text-ink-muted hover:text-ink-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            onClick={closePalette}
            aria-label="Esc — close command palette"
            className="inline-flex items-center justify-center rounded border border-line-control bg-surface-elevated px-2 py-1 text-xs text-ink-secondary hover:text-ink-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
          >
            Esc
          </button>
        </div>

        <div className="sr-only" role="status" aria-live="polite">
          {loading ? 'Searching investigations' : `${entries.length} results available`}
        </div>

        <div id={listboxId} role="listbox" aria-label="Command results" className="max-h-[60vh] overflow-y-auto p-2 space-y-3">
          {loading && results.length === 0 && (
            <div className="px-3 py-6 text-center text-sm text-ink-muted">Loading investigations…</div>
          )}

          {!loading && entries.length === 0 && (
            <div className="px-3 py-6 text-center text-sm text-ink-secondary">
              No matching investigations, indicators, or commands.
            </div>
          )}

          {grouped.map(({ group, items }) => (
            <div key={group} role="group" aria-label={group}>
              <div className="px-3 py-1.5 text-xs font-medium text-ink-muted">{group}</div>
              <div className="space-y-0.5">
                {items.map(({ item, idx }) => {
                  const Icon = item.icon;
                  const selected = idx === clampedActiveIndex;
                  return (
                    <button
                      key={item.id}
                      id={item.id}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => activateEntry(item)}
                      className={cn(
                        'w-full text-left flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-sm transition-colors',
                        selected
                          ? 'bg-accent/15 text-ink-primary border border-accent/40'
                          : 'text-ink-secondary hover:bg-surface-elevated hover:text-ink-primary border border-transparent',
                      )}
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <Icon className={cn('w-4 h-4 shrink-0', selected ? 'text-accent' : 'text-ink-muted')} />
                        <div className="min-w-0">
                          <div className="font-medium text-ink-primary truncate">{item.label}</div>
                          {item.secondary && (
                            <div className="text-xs font-mono text-ink-muted truncate">{item.secondary}</div>
                          )}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        {item.verdict && <VerdictBadge verdict={item.verdict} size="sm" />}
                        {item.riskScore !== undefined && (
                          <span className="text-xs font-mono tabular-nums text-ink-muted">
                            {Math.round(item.riskScore)}/100
                          </span>
                        )}
                        {item.shortcut && <KeyboardHint keys={item.shortcut.split(' ')} />}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        <div className="px-4 py-2.5 border-t border-line-subtle bg-surface-elevated/50 flex flex-wrap items-center justify-between gap-3 text-xs text-ink-muted">
          <div className="flex items-center gap-4">
            <KeyboardHint keys={['↑', '↓']} separator="/" label="Move" />
            <KeyboardHint keys="Enter" label="Open" />
            <KeyboardHint keys="Esc" label="Close" />
          </div>
          <span>Defanged display · Searches stay local to tenant session</span>
        </div>
      </div>
    </div>
  );
}
