import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/router';
import {
  Activity,
  Brain,
  FileSearch,
  Inbox,
  LayoutDashboard,
  LogIn,
  LogOut,
  Menu,
  Radar,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useAuth } from '../lib/auth/AuthContext';

interface NavGroup {
  name: string;
  items: Array<{
    href: string;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    hotkey?: string;
  }>;
}

const navGroups: NavGroup[] = [
  {
    name: '01 // TRIAGE & QUEUE',
    items: [
      { href: '/', label: 'Overview', icon: LayoutDashboard, hotkey: '1' },
      { href: '/inbox', label: 'Smart Inbox', icon: Inbox, hotkey: '2' },
    ],
  },
  {
    name: '02 // FORENSICS & INTEL',
    items: [
      { href: '/investigations', label: 'Investigations', icon: FileSearch, hotkey: '3' },
      { href: '/indicators', label: 'Threat Indicators', icon: Radar, hotkey: '4' },
      { href: '/reports', label: 'Security Reports', icon: Activity, hotkey: '5' },
    ],
  },
  {
    name: '03 // GOVERNANCE & ENGINE',
    items: [
      { href: '/brain', label: 'Brain & Drift', icon: Brain, hotkey: '6' },
      { href: '/admin', label: 'Admin Console', icon: Shield, hotkey: '7' },
      { href: '/settings', label: 'Workspace', icon: Settings, hotkey: '8' },
    ],
  },
];

export default function AppShell({ children }: { children: React.ReactNode }) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const router = useRouter();
  const { principal, isAuthenticated, logout } = useAuth();

  const allItems = navGroups.flatMap((g) => g.items);
  const activeItem =
    allItems.find((item) =>
      item.href === '/' ? router.pathname === '/' : router.pathname.startsWith(item.href),
    ) || { label: 'Operations Console' };

  const handleLogout = async () => {
    await logout();
    await router.push('/login');
  };

  return (
    <div className="min-h-screen bg-bg-primary text-text-primary flex flex-col font-sans selection:bg-accent-cyan/20 selection:text-accent-cyan">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex flex-col w-64 bg-bg-secondary border-r border-border-default/80 fixed inset-y-0 left-0 z-50">
        <div className="px-5 py-4 border-b border-border-default/80 bg-bg-primary/40">
          <Link href="/" className="flex items-center justify-between group">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded bg-accent-cyan/10 border border-accent-cyan/40 flex items-center justify-center text-accent-cyan transition-all group-hover:border-accent-cyan">
                <ShieldCheck className="w-4 h-4 text-accent-cyan" />
              </div>
              <div>
                <div className="flex items-center gap-1.5">
                  <span className="font-semibold text-sm tracking-[0.18em] text-text-primary font-mono">
                    SENTINEL
                  </span>
                  <span className="text-[9px] font-mono px-1 py-0.2 rounded bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30">
                    v0.1
                  </span>
                </div>
                <p className="text-[9px] font-mono uppercase tracking-[0.22em] text-text-muted mt-0.5">
                  Threat Interceptor
                </p>
              </div>
            </div>
          </Link>
        </div>

        <div className="px-3 pt-3 pb-1">
          <Link
            href="/indicators"
            className="w-full flex items-center justify-between px-2.5 py-1.5 rounded border border-border-default bg-bg-primary/60 text-text-muted hover:text-text-primary hover:border-accent-cyan/40 transition-colors text-xs font-mono"
          >
            <div className="flex items-center gap-2">
              <Radar className="w-3.5 h-3.5 text-accent-cyan" />
              <span className="text-[11px]">Quick IOC Search</span>
            </div>
            <kbd className="kbd-key">/</kbd>
          </Link>
        </div>

        <nav aria-label="Primary navigation" className="flex-1 px-3 py-3 space-y-4 overflow-y-auto">
          {navGroups.map((group) => (
            <div key={group.name} className="space-y-1">
              <div className="px-2.5 py-1 text-[9px] font-mono uppercase tracking-widest text-text-muted">
                {group.name}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive =
                    item.href === '/'
                      ? router.pathname === '/'
                      : router.pathname.startsWith(item.href);
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      aria-current={isActive ? 'page' : undefined}
                      className={`group relative flex items-center justify-between px-2.5 py-2 rounded transition-all text-xs ${
                        isActive
                          ? 'bg-accent-cyan/10 text-accent-cyan font-semibold'
                          : 'text-text-secondary hover:bg-bg-tertiary hover:text-text-primary'
                      }`}
                    >
                      {isActive && (
                        <div className="absolute left-0 top-1.5 bottom-1.5 w-0.5 bg-accent-cyan rounded-r" />
                      )}
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Icon
                          className={`w-3.5 h-3.5 flex-shrink-0 ${
                            isActive
                              ? 'text-accent-cyan'
                              : 'text-text-muted group-hover:text-text-secondary'
                          }`}
                        />
                        <span className="truncate">{item.label}</span>
                      </div>
                      {item.hotkey && (
                        <span className="text-[9px] font-mono text-text-muted/60 opacity-0 group-hover:opacity-100 transition-opacity">
                          {item.hotkey}
                        </span>
                      )}
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Authenticated Session Status Footer */}
        <div className="m-3 rounded border border-border-default/80 bg-bg-primary/70 p-2.5 font-mono text-[10px] space-y-2">
          <div className="flex items-center justify-between text-text-muted border-b border-border-default/50 pb-1.5">
            <span className="uppercase text-[9px] tracking-wider text-accent-cyan">SESSION</span>
            <span className="text-text-primary truncate max-w-[120px]">
              {principal ? principal.role.toUpperCase() : 'UNAUTHENTICATED'}
            </span>
          </div>
          {principal ? (
            <div className="space-y-1 text-text-secondary">
              <div className="truncate" title={principal.key_name}>
                <span className="text-text-muted">ACTOR: </span>
                <span className="text-text-primary">{principal.key_name}</span>
              </div>
              <div className="truncate">
                <span className="text-text-muted">TENANT: </span>
                <span className="text-accent-cyan">{principal.tenant_id}</span>
              </div>
            </div>
          ) : (
            <p className="text-text-muted">Sign in to access tenant APIs.</p>
          )}
          <div>
            {isAuthenticated ? (
              <button
                type="button"
                onClick={handleLogout}
                className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded border border-border-default hover:border-accent-red/40 hover:text-accent-red transition-colors text-[11px]"
              >
                <LogOut className="w-3 h-3" /> Sign Out
              </button>
            ) : (
              <Link
                href="/login"
                className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded border border-accent-cyan/40 text-accent-cyan hover:bg-accent-cyan/10 transition-colors text-[11px]"
              >
                <LogIn className="w-3 h-3" /> Sign In
              </Link>
            )}
          </div>
        </div>
      </aside>

      {/* Mobile Header */}
      <header className="md:hidden flex items-center justify-between px-4 py-3 border-b border-border-default bg-bg-secondary/95 backdrop-blur-md sticky top-0 z-40">
        <Link href="/" className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-accent-cyan/15 border border-accent-cyan/30 flex items-center justify-center">
            <ShieldCheck className="w-4 h-4 text-accent-cyan" />
          </div>
          <span className="font-semibold text-base tracking-wider">SENTINEL</span>
        </Link>
        <div className="flex items-center gap-2">
          {!isAuthenticated && (
            <Link
              href="/login"
              className="px-2.5 py-1 rounded border border-accent-cyan/40 text-accent-cyan text-xs font-mono"
            >
              Sign In
            </Link>
          )}
          <button
            type="button"
            onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            aria-label="Toggle navigation menu"
            className="p-2 rounded-lg border border-border-default text-text-secondary hover:text-text-primary hover:bg-bg-tertiary transition-colors"
          >
            {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
          </button>
        </div>
      </header>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div
          className="md:hidden fixed inset-0 z-50 bg-black/60 backdrop-blur-sm"
          onClick={() => setMobileMenuOpen(false)}
        >
          <div
            className="w-72 h-full bg-bg-secondary border-r border-border-default flex flex-col p-4 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between pb-4 border-b border-border-default mb-4">
              <span className="font-semibold text-base tracking-wider">SENTINEL</span>
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 rounded text-text-muted hover:text-text-primary"
              >
                <X size={18} />
              </button>
            </div>
            <nav aria-label="Mobile navigation" className="flex-1 space-y-1 overflow-y-auto">
              {allItems.map((item) => {
                const Icon = item.icon;
                const isActive =
                  item.href === '/'
                    ? router.pathname === '/'
                    : router.pathname.startsWith(item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center gap-3 px-3 py-2.5 rounded-lg transition-colors font-medium text-xs ${
                      isActive
                        ? 'bg-accent-cyan/10 text-accent-cyan'
                        : 'text-text-secondary hover:bg-bg-tertiary hover:text-text-primary'
                    }`}
                    onClick={() => setMobileMenuOpen(false)}
                  >
                    <Icon className="w-4 h-4" />
                    <span>{item.label}</span>
                  </Link>
                );
              })}
            </nav>
            <div className="pt-4 border-t border-border-default">
              {isAuthenticated ? (
                <button
                  type="button"
                  onClick={handleLogout}
                  className="w-full flex items-center justify-center gap-2 py-2 rounded border border-border-default text-xs text-text-secondary hover:text-accent-red"
                >
                  <LogOut className="w-3.5 h-3.5" /> Sign Out
                </button>
              ) : (
                <Link
                  href="/login"
                  className="w-full flex items-center justify-center gap-2 py-2 rounded border border-accent-cyan/40 text-xs text-accent-cyan"
                  onClick={() => setMobileMenuOpen(false)}
                >
                  <LogIn className="w-3.5 h-3.5" /> Sign In
                </Link>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className="flex-1 md:ml-64 flex flex-col min-h-0 overflow-y-auto">
        <div className="hidden md:flex items-center justify-between h-13 px-8 border-b border-border-default/80 bg-bg-secondary/60 backdrop-blur-md sticky top-0 z-30 font-mono text-xs">
          <div className="text-xs text-text-muted flex items-center gap-2">
            <span>OPS // SENTINEL</span>
            <span className="text-border-strong">/</span>
            <span className="text-accent-cyan font-semibold">{activeItem.label}</span>
          </div>
          <div className="flex items-center gap-4 text-xs text-text-muted">
            {principal ? (
              <span className="text-[11px] text-text-secondary">
                {principal.key_name} ({principal.role})
              </span>
            ) : (
              <Link href="/login" className="text-accent-cyan hover:underline">
                Sign In Required
              </Link>
            )}
          </div>
        </div>
        <div className="flex-1">{children}</div>
      </main>
    </div>
  );
}
