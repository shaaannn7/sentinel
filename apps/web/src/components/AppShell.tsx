import React, { useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/router';
import {
  Activity,
  AlertTriangle,
  ChevronsUpDown,
  HelpCircle,
  LogIn,
  LogOut,
  Search,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../lib/auth/AuthContext';
import { buildLoginHref } from '../lib/auth/redirects';
import { useHealth } from '../lib/hooks/useInvestigation';
import {
  NAV_GROUPS,
  buildBreadcrumbs,
  canAccessNavItem,
  isNavItemActive,
} from '../lib/navigation/navConfig';
import { useTheme } from '../lib/theme/ThemeContext';
import { CommandPalette } from './navigation/CommandPalette';
import { ShortcutsDialog } from './navigation/ShortcutsDialog';
import { useGlobalShortcuts } from './navigation/useGlobalShortcuts';
import { Banner } from './ui/Banner';
import { Chip } from './ui/Chip';
import { ConsoleFrame } from './ui/ConsoleFrame';
import { KeyboardHint } from './ui/KeyboardHint';
import { Menu } from './ui/Menu';
import { ThemeSwitch } from './ui/ThemeSwitch';
import { Tooltip } from './ui/Tooltip';
import { cn } from './ui/cn';

export interface AppShellProps {
  children: React.ReactNode;
  routeLabel?: string;
}

export default function AppShell({ children, routeLabel }: AppShellProps) {
  const router = useRouter();
  const {
    principal,
    isAuthenticated,
    sessionExpired,
    tenantLabel,
    hasPermission,
    logout,
  } = useAuth();
  const { theme, setTheme } = useTheme();
  const { data: health } = useHealth(isAuthenticated);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const searchTriggerRef = useRef<HTMLButtonElement>(null);

  const canUpload = hasPermission('investigations:create');
  const canOpenWorkspace =
    hasPermission('investigations:create') ||
    hasPermission('tenant:settings') ||
    hasPermission('keys:manage');

  useGlobalShortcuts({
    onOpenSearch: () => setPaletteOpen(true),
    onOpenHelp: () => setShortcutsOpen(true),
    canUpload,
    enabled: isAuthenticated,
  });

  const handleLogout = async (closeDrawer?: () => void) => {
    closeDrawer?.();
    await logout();
    await router.push('/login');
  };

  const rawBreadcrumbs = buildBreadcrumbs(router.pathname, router.query);
  // Avoid displaying a duplicate truncated raw UUID crumb when routeLabel already shows the external case ID.
  const breadcrumbs =
    router.pathname.startsWith('/investigations/[id]') && routeLabel && rawBreadcrumbs.length >= 3
      ? [rawBreadcrumbs[0], rawBreadcrumbs[rawBreadcrumbs.length - 1]]
      : rawBreadcrumbs;
  const visibleGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => canAccessNavItem(item, hasPermission)),
  })).filter((group) => group.items.length > 0);

  const failedJobs = health?.queue?.failed ?? 0;
  const queuedJobs = health?.queue?.queued ?? 0;

  const brand = (
    <Link
      href="/"
      className="flex items-center gap-2.5 min-w-0 rounded-md px-1 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
    >
      <div className="w-7 h-7 rounded-md bg-accent-fill flex items-center justify-center text-accent-fill-fg shrink-0">
        <ShieldCheck className="w-4 h-4" aria-hidden="true" />
      </div>
      <div className="min-w-0">
        <div className="text-sm font-semibold tracking-tight text-ink-primary leading-tight">
          Sentinel
        </div>
        <div className="text-xs text-ink-muted truncate leading-tight">
          Email investigation
        </div>
      </div>
    </Link>
  );

  const brandCompact = (
    <Tooltip content="Sentinel — Email investigation" side="right">
      <Link
        href="/"
        aria-label="SENTINEL Home"
        className="w-9 h-9 rounded-md bg-accent-fill flex items-center justify-center text-accent-fill-fg hover:bg-accent-fill-hover transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
      >
        <ShieldCheck className="w-4 h-4" aria-hidden="true" />
      </Link>
    </Tooltip>
  );

  const renderSidebarContent = (collapsed: boolean, closeDrawer?: () => void) => (
    <nav aria-label={closeDrawer ? 'Mobile navigation' : 'Primary navigation'} className="space-y-4">
      {visibleGroups.map((group, groupIdx) => (
        <div key={group.id} className="space-y-0.5">
          {collapsed ? (
            <>
              <span className="sr-only">{group.label}</span>
              {groupIdx > 0 && <div className="my-2 h-px bg-line-subtle" aria-hidden="true" />}
            </>
          ) : (
            <div className="px-2.5 pb-1 text-xs font-medium text-ink-muted">{group.label}</div>
          )}

          <div className="flex flex-col gap-0.5">
            {group.items.map((item) => {
              const Icon = item.icon;
              const isActive = isNavItemActive(item.href, router.pathname);
              const linkClass = cn(
                'group relative flex items-center rounded-md text-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring',
                collapsed
                  ? 'justify-center min-h-[40px] w-full'
                  : cn('justify-between gap-2.5 px-2.5', closeDrawer ? 'min-h-[44px]' : 'min-h-[34px]'),
                isActive
                  ? 'bg-surface-elevated text-ink-primary font-medium'
                  : 'text-ink-secondary hover:bg-surface-elevated/60 hover:text-ink-primary',
              );

              const linkNode = (
                <Link
                  key={item.id}
                  href={item.href}
                  aria-label={collapsed ? item.label : undefined}
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => closeDrawer?.()}
                  className={linkClass}
                >
                  {isActive && !collapsed && (
                    <span
                      className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-full bg-accent"
                      aria-hidden="true"
                    />
                  )}
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon
                      className={cn(
                        'w-4 h-4 shrink-0',
                        isActive ? 'text-accent' : 'text-ink-muted group-hover:text-ink-primary',
                      )}
                      aria-hidden="true"
                    />
                    {!collapsed && <span className="truncate">{item.label}</span>}
                    {collapsed && <span className="sr-only">{item.label}</span>}
                  </span>
                  {!collapsed && item.shortcut && (
                    <span className="hidden xl:inline text-xs font-mono text-ink-muted opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity">
                      {item.shortcut}
                    </span>
                  )}
                </Link>
              );

              return collapsed ? (
                <Tooltip key={item.id} content={item.label} side="right" className="w-full flex">
                  {linkNode}
                </Tooltip>
              ) : (
                linkNode
              );
            })}
          </div>
        </div>
      ))}
    </nav>
  );

  const renderSidebarFooter = (collapsed: boolean, closeDrawer?: () => void) => {
    if (!principal || !isAuthenticated) {
      return (
        <Link
          href={buildLoginHref(router.asPath)}
          onClick={() => closeDrawer?.()}
          className={cn(
            'flex items-center justify-center gap-2 rounded-lg bg-accent-fill px-3 py-2 text-sm font-semibold text-accent-fill-fg hover:bg-accent-fill-hover transition-colors min-h-[44px]',
            collapsed && 'px-0',
          )}
        >
          <LogIn className="w-4 h-4 shrink-0" aria-hidden="true" />
          {!collapsed && <span>Sign In</span>}
          {collapsed && <span className="sr-only">Sign In</span>}
        </Link>
      );
    }

    const initial = principal.key_name.trim().charAt(0).toUpperCase() || 'A';

    return (
      <div className="space-y-2">
        {closeDrawer && (
          <div className="space-y-1.5 pb-1">
            <div className="text-xs font-medium text-ink-muted px-0.5">Appearance</div>
            <ThemeSwitch className="w-full grid grid-cols-3" />
          </div>
        )}
        <Menu className="w-full block">
          <Menu.Trigger
            aria-label={collapsed ? `Account menu for ${principal.key_name}` : undefined}
            className={cn(
              'w-full border border-transparent hover:border-line-subtle bg-transparent hover:bg-surface-elevated min-h-[40px]',
              collapsed ? 'justify-center px-0' : 'justify-between px-2 py-1.5',
            )}
          >
            <span className="flex items-center gap-2 min-w-0">
              <span
                className="w-6 h-6 rounded-full bg-accent-fill text-accent-fill-fg text-xs font-semibold flex items-center justify-center shrink-0"
                aria-hidden="true"
              >
                {initial}
              </span>
              {!collapsed && (
                <span className="min-w-0 text-left">
                  <span className="block text-xs font-medium text-ink-primary truncate">
                    {principal.key_name}
                  </span>
                  <span className="block text-xs text-ink-muted truncate">
                    {principal.role} · {tenantLabel}
                  </span>
                </span>
              )}
            </span>
            {!collapsed && <ChevronsUpDown className="w-3.5 h-3.5 text-ink-muted shrink-0" aria-hidden="true" />}
          </Menu.Trigger>

          <Menu.Content align="left" side="top" className="w-64">
            <div className="px-2.5 py-2 border-b border-line-subtle space-y-1">
              <div className="text-xs font-medium text-ink-primary truncate">{principal.key_name}</div>
              <div className="flex items-center justify-between gap-2 text-xs text-ink-muted">
                <span>Role: {principal.role}</span>
                <span>{tenantLabel}</span>
              </div>
              <div className="text-xs font-mono text-ink-muted truncate" title={principal.tenant_id}>
                ID: {principal.tenant_id.slice(0, 13)}…
              </div>
            </div>

            {canOpenWorkspace && (
              <Menu.Item
                onSelect={() => {
                  closeDrawer?.();
                  void router.push('/settings');
                }}
              >
                <Settings className="w-4 h-4 text-ink-muted" aria-hidden="true" />
                <span>Workspace Settings</span>
              </Menu.Item>
            )}

            <Menu.Item
              onSelect={() => {
                closeDrawer?.();
                setShortcutsOpen(true);
              }}
            >
              <HelpCircle className="w-4 h-4 text-ink-muted" aria-hidden="true" />
              <span>Keyboard Shortcuts (?)</span>
            </Menu.Item>

            <Menu.Item
              onSelect={() => {
                setTheme(theme === 'dark' ? 'light' : theme === 'light' ? 'system' : 'dark');
              }}
            >
              <Activity className="w-4 h-4 text-ink-muted" aria-hidden="true" />
              <span>Theme: {theme}</span>
            </Menu.Item>

            <Menu.Separator />

            <Menu.Item tone="danger" onSelect={() => void handleLogout(closeDrawer)}>
              <LogOut className="w-4 h-4" aria-hidden="true" />
              <span>Sign Out</span>
            </Menu.Item>
          </Menu.Content>
        </Menu>
      </div>
    );
  };

  const topBar = (
    <>
      <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
        <Link
          href="/"
          className="text-ink-muted hover:text-ink-primary transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
        >
          Sentinel
        </Link>
        {breadcrumbs.map((crumb, idx) => {
          const isLast = idx === breadcrumbs.length - 1;
          const label = isLast && routeLabel ? routeLabel : crumb.label;
          return (
            <React.Fragment key={`${crumb.label}-${idx}`}>
              <span aria-hidden="true" className="text-ink-muted">
                /
              </span>
              {crumb.href && !isLast ? (
                <Link
                  href={crumb.href}
                  className="text-ink-secondary hover:text-ink-primary transition-colors truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
                >
                  {label}
                </Link>
              ) : (
                <span className="font-medium text-ink-primary truncate">{label}</span>
              )}
            </React.Fragment>
          );
        })}
      </nav>

      <div className="flex items-center gap-2.5 shrink-0">
        {isAuthenticated && health && failedJobs > 0 && (
          <Link
            href="/investigations?status=failed"
            className="inline-flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded-md"
          >
            <Chip label="Queue" value={`${failedJobs} failed`} tone="fail" />
          </Link>
        )}

        {isAuthenticated && health && failedJobs === 0 && queuedJobs > 0 && (
          <Link
            href="/investigations?status=queued"
            className="inline-flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded-md"
          >
            <Chip label="Queue" value={`${queuedJobs} active`} tone="info" />
          </Link>
        )}

        {isAuthenticated && health && !health.ready && (
          <span className="inline-flex items-center gap-1.5 rounded-md border border-status-warning-border bg-status-warning-bg px-2.5 py-1 text-xs font-medium text-status-warning-fg">
            <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Backend degraded</span>
          </span>
        )}

        <button
          ref={searchTriggerRef}
          type="button"
          onClick={() => setPaletteOpen(true)}
          aria-label="Search investigations and indicators"
          className="inline-flex items-center justify-between gap-3 rounded-md border border-line-default bg-surface-inset px-2.5 py-1 text-xs text-ink-secondary hover:text-ink-primary hover:border-line-control transition-colors min-h-[30px] min-w-[180px] lg:min-w-[230px]"
        >
          <span className="flex items-center gap-2">
            <Search className="w-3.5 h-3.5 text-ink-muted" aria-hidden="true" />
            <span>Search…</span>
          </span>
          <KeyboardHint keys="/" />
        </button>

        <Tooltip content="Keyboard shortcuts (?)" side="bottom">
          <button
            type="button"
            onClick={() => setShortcutsOpen(true)}
            aria-label="Keyboard shortcuts"
            className="inline-flex items-center justify-center min-w-[30px] min-h-[30px] rounded-md border border-transparent text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
          >
            <HelpCircle className="w-4 h-4" aria-hidden="true" />
          </button>
        </Tooltip>

        <div className="hidden lg:block">
          <ThemeSwitch />
        </div>
      </div>
    </>
  );

  const mobileHeaderActions = (
    <button
      type="button"
      onClick={() => setPaletteOpen(true)}
      aria-label="Search investigations and indicators"
      className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] rounded-md border border-line-control bg-surface-raised text-ink-secondary hover:text-ink-primary transition-colors"
    >
      <Search className="w-5 h-5" aria-hidden="true" />
    </button>
  );

  return (
    <ConsoleFrame
      brand={brand}
      brandCompact={brandCompact}
      sidebarContent={renderSidebarContent}
      sidebarFooter={renderSidebarFooter}
      topBar={topBar}
      mobileHeaderActions={mobileHeaderActions}
    >
      {sessionExpired && (
        <div className="mx-auto w-full max-w-7xl px-4 sm:px-6 lg:px-8 pt-4">
          <Banner
            tone="warning"
            title="Session expired"
            actions={
              <Link
                href={buildLoginHref(router.asPath)}
                className="inline-flex items-center justify-center min-h-[36px] rounded-md bg-accent-fill px-3.5 py-1.5 text-sm font-semibold text-accent-fill-fg hover:bg-accent-fill-hover transition-colors whitespace-nowrap"
              >
                Re-authenticate
              </Link>
            }
          >
            Your session expired. Sign in again to continue working on this page without losing context.
          </Banner>
        </div>
      )}

      {children}

      <CommandPalette
        open={paletteOpen}
        onOpenChange={setPaletteOpen}
        hasPermission={hasPermission}
        returnFocusTo={searchTriggerRef}
      />

      <ShortcutsDialog
        open={shortcutsOpen}
        onOpenChange={setShortcutsOpen}
        canUpload={canUpload}
      />
    </ConsoleFrame>
  );
}
