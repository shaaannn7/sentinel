import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { Activity, Brain, Command, FileSearch, Inbox, LayoutDashboard, Menu, Radar, Settings, ShieldCheck, X } from 'lucide-react';

interface NavGroup {
  name: string;
  items: Array<{
    href: string;
    label: string;
    icon: any;
    badge?: string;
    hotkey?: string;
  }>;
}

const navGroups: NavGroup[] = [
  {
    name: '01 // TRIAGE & QUEUE',
    items: [
      { href: '/', label: 'Overview', icon: LayoutDashboard, hotkey: '1' },
      { href: '/inbox', label: 'Smart Inbox', icon: Inbox, badge: '5', hotkey: '2' },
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
    name: '03 // CORE & POLICIES',
    items: [
      { href: '/brain', label: 'Brain & ML Model', icon: Brain, hotkey: '6' },
      { href: '/settings', label: 'Configuration', icon: Settings, hotkey: '7' },
    ],
  },
];

export default function AppShell({ children }: { children: React.ReactNode }) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const router = useRouter();

  const allItems = navGroups.flatMap((g) => g.items);
  const activeItem = allItems.find((item) =>
    item.href === '/' ? router.pathname === '/' : router.pathname.startsWith(item.href)
  ) || { label: 'Operations Console' };

  return (
    <div className="min-h-screen bg-bg-primary text-text-primary flex flex-col font-sans selection:bg-accent-cyan/20 selection:text-accent-cyan">
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex flex-col w-64 bg-bg-secondary border-r border-border-default/80 fixed inset-y-0 left-0 z-50">
        {/* Brand Header */}
        <div className="px-5 py-4 border-b border-border-default/80 bg-bg-primary/40">
          <Link href="/" className="flex items-center justify-between group">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded bg-accent-cyan/10 border border-accent-cyan/40 flex items-center justify-center text-accent-cyan transition-all group-hover:border-accent-cyan group-hover:shadow-[0_0_12px_rgba(114,227,196,0.35)]">
                <ShieldCheck className="w-4 h-4 text-accent-cyan" />
              </div>
              <div>
                <div className="flex items-center gap-1.5">
                  <span className="font-semibold text-sm tracking-[0.18em] text-text-primary font-mono">SENTINEL</span>
                  <span className="text-[9px] font-mono px-1 py-0.2 rounded bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30">v0.1</span>
                </div>
                <p className="text-[9px] font-mono uppercase tracking-[0.22em] text-text-muted mt-0.5">Threat Interceptor</p>
              </div>
            </div>
          </Link>
        </div>

        {/* Quick Command Bar Trigger */}
        <div className="px-3 pt-3 pb-1">
          <Link
            href="/indicators"
            className="w-full flex items-center justify-between px-2.5 py-1.5 rounded border border-border-default bg-bg-primary/60 text-text-muted hover:text-text-primary hover:border-accent-cyan/40 transition-colors text-xs font-mono group"
          >
            <div className="flex items-center gap-2">
              <Radar className="w-3.5 h-3.5 text-accent-cyan" />
              <span className="text-[11px]">Quick IOC Search...</span>
            </div>
            <kbd className="kbd-key">⌘K</kbd>
          </Link>
        </div>

        {/* Grouped Navigation */}
        <nav className="flex-1 px-3 py-3 space-y-4 overflow-y-auto">
          {navGroups.map((group) => (
            <div key={group.name} className="space-y-1">
              <div className="px-2.5 py-1 text-[9px] font-mono uppercase tracking-widest text-text-muted flex items-center justify-between">
                <span>{group.name}</span>
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = item.href === '/' ? router.pathname === '/' : router.pathname.startsWith(item.href);
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      className={`group relative flex items-center justify-between px-2.5 py-2 rounded transition-all text-xs ${
                        isActive
                          ? 'bg-accent-cyan/10 text-accent-cyan font-semibold shadow-[inset_0_1px_0_rgba(255,255,255,0.05)]'
                          : 'text-text-secondary hover:bg-bg-tertiary hover:text-text-primary'
                      }`}
                    >
                      {/* Active indicator bar */}
                      {isActive && (
                        <div className="absolute left-0 top-1.5 bottom-1.5 w-0.5 bg-accent-cyan rounded-r shadow-[0_0_8px_rgba(114,227,196,0.8)]" />
                      )}
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Icon className={`w-3.5 h-3.5 flex-shrink-0 ${isActive ? 'text-accent-cyan' : 'text-text-muted group-hover:text-text-secondary'}`} />
                        <span className="truncate">{item.label}</span>
                      </div>
                      <div className="flex items-center gap-1.5 flex-shrink-0">
                        {item.badge && (
                          <span className={`text-[10px] font-mono font-bold px-1.5 py-0.2 rounded ${
                            isActive
                              ? 'bg-accent-cyan text-bg-primary shadow-[0_0_8px_rgba(114,227,196,0.4)]'
                              : 'bg-bg-primary text-accent-cyan border border-accent-cyan/30'
                          }`}>
                            {item.badge}
                          </span>
                        )}
                        <span className="text-[9px] font-mono text-text-muted/60 opacity-0 group-hover:opacity-100 transition-opacity">
                          {item.hotkey}
                        </span>
                      </div>
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* Live Engine Telemetry Block */}
        <div className="m-3 rounded border border-border-default/80 bg-bg-primary/70 p-2.5 font-mono text-[10px] space-y-1.5">
          <div className="flex items-center justify-between text-text-muted border-b border-border-default/50 pb-1.5">
            <span className="uppercase text-[9px] tracking-wider text-accent-cyan">ANALYSIS ENGINE</span>
            <span className="text-accent-green flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-accent-green telemetry-beacon" />
              ONLINE
            </span>
          </div>
          <div className="grid grid-cols-2 gap-1 text-[10px] text-text-secondary">
            <div>
              <span className="text-text-muted">LATENCY: </span>
              <span className="text-text-primary">18ms</span>
            </div>
            <div>
              <span className="text-text-muted">RULES: </span>
              <span className="text-text-primary">80 ACT</span>
            </div>
            <div>
              <span className="text-text-muted">BRAIN: </span>
              <span className="text-accent-cyan">ENS-V2</span>
            </div>
            <div>
              <span className="text-text-muted">MODE: </span>
              <span className="text-amber-400">DEMO</span>
            </div>
          </div>
        </div>

        {/* Dual Mode Switch Footer */}
        <div className="px-4 py-3 border-t border-border-default/80 bg-bg-primary/40 flex items-center justify-between text-xs text-text-muted">
          <div className="flex items-center gap-2">
            <Command className="w-3.5 h-3.5 text-text-muted" />
            <span className="font-mono text-[11px] text-text-secondary">CLI Sync Active</span>
          </div>
          <span className="font-mono text-[10px] text-text-muted px-1.5 py-0.5 rounded bg-bg-tertiary border border-border-default/60">
            :8000
          </span>
        </div>
      </aside>

      {/* Mobile Header */}
      <header className="md:hidden flex items-center justify-between px-4 py-3 border-b border-border-default bg-bg-secondary/95 backdrop-blur-md sticky top-0 z-40">
        <Link href="/" className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-accent-cyan/15 border border-accent-cyan/30 flex items-center justify-center">
            <ShieldCheck className="w-4 h-4 text-accent-cyan" />
          </div>
          <div>
            <span className="font-semibold text-base tracking-wider">SENTINEL</span>
            <span className="text-[9px] font-mono text-accent-cyan ml-1.5 uppercase">OS</span>
          </div>
        </Link>
        <button
          onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
          aria-label="Toggle navigation menu"
          className="p-2 rounded-lg border border-border-default text-text-secondary hover:text-text-primary hover:bg-bg-tertiary transition-colors"
        >
          {mobileMenuOpen ? <X size={18} /> : <Menu size={18} />}
        </button>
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
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-accent-cyan/15 border border-accent-cyan/30 flex items-center justify-center">
                  <ShieldCheck className="w-4 h-4 text-accent-cyan" />
                </div>
                <span className="font-semibold text-base tracking-wider">SENTINEL</span>
              </div>
              <button
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 rounded text-text-muted hover:text-text-primary"
              >
                <X size={18} />
              </button>
            </div>

            <nav className="flex-1 space-y-1 overflow-y-auto">
              {allItems.map((item) => {
                const Icon = item.icon;
                const isActive = item.href === '/' ? router.pathname === '/' : router.pathname.startsWith(item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center justify-between px-3 py-2.5 rounded-lg transition-colors font-medium text-xs ${
                      isActive
                        ? 'bg-accent-cyan/10 text-accent-cyan ring-1 ring-accent-cyan/30'
                        : 'text-text-secondary hover:bg-bg-tertiary hover:text-text-primary'
                    }`}
                    onClick={() => setMobileMenuOpen(false)}
                  >
                    <div className="flex items-center gap-3">
                      <Icon className={`w-4 h-4 ${isActive ? 'text-accent-cyan' : 'text-text-muted'}`} />
                      <span>{item.label}</span>
                    </div>
                    {item.badge && (
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-bg-tertiary text-accent-cyan font-bold">
                        {item.badge}
                      </span>
                    )}
                  </Link>
                );
              })}
            </nav>

            <div className="pt-4 border-t border-border-default text-xs text-text-muted flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-accent-green"></span>
              <span className="font-mono text-[11px]">Engine Operational</span>
            </div>
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className="flex-1 md:ml-64 flex flex-col min-h-0 overflow-y-auto">
        <div className="hidden md:flex items-center justify-between h-13 px-8 border-b border-border-default/80 bg-bg-secondary/60 backdrop-blur-md sticky top-0 z-30 font-mono text-xs">
          <div className="text-xs text-text-muted flex items-center gap-2">
            <span className="text-text-muted">OPS // SENTINEL</span>
            <span className="text-border-strong font-mono">/</span>
            <span className="text-accent-cyan font-semibold">{activeItem.label}</span>
          </div>
          <div className="flex items-center gap-4 text-xs text-text-muted">
            <div className="flex items-center gap-2">
              <span className="relative flex h-2 w-2">
                <span className="relative inline-flex rounded-full h-2 w-2 bg-accent-green telemetry-beacon"></span>
              </span>
              <span className="text-[11px] text-text-secondary">LIVE DEFENSE</span>
            </div>
            <div className="h-3 w-px bg-border-default" />
            <span className="font-mono text-[10px] uppercase text-text-muted bg-bg-primary px-2 py-0.5 rounded border border-border-default">
              AIR-GAPPED DEMO
            </span>
          </div>
        </div>
        <div className="flex-1">
          {children}
        </div>
      </main>
    </div>
  );
}