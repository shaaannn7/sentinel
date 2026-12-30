import React, { useEffect, useRef, useState } from 'react';
import { Menu as MenuIcon, X } from 'lucide-react';
import { cn } from './cn';

export interface ConsoleNavItem {
  id: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  active?: boolean;
  onSelect?: () => void;
  href?: string;
}

export interface ConsoleFrameProps {
  brand: React.ReactNode;
  brandCompact?: React.ReactNode;
  sidebarContent: (collapsed: boolean, closeDrawer?: () => void) => React.ReactNode;
  sidebarFooter?: (collapsed: boolean, closeDrawer?: () => void) => React.ReactNode;
  topBar: React.ReactNode;
  mobileHeaderActions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

/**
 * Responsive application frame enforcing:
 * - Skip-to-content link
 * - Sticky unclipped top bar (h-14)
 * - Sidebar collapsed to 64px icon rail on md..lg (768-1279px) and full 256px at xl (>=1280px)
 * - Accessible Escape-closable drawer on <768px viewports
 * - Max-width readable main column
 */
export function ConsoleFrame({
  brand,
  brandCompact,
  sidebarContent,
  sidebarFooter,
  topBar,
  mobileHeaderActions,
  children,
  className,
}: ConsoleFrameProps) {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const openBtnRef = useRef<HTMLButtonElement>(null);
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const closeDrawer = () => setDrawerOpen(false);

  useEffect(() => {
    if (!drawerOpen) return;
    closeBtnRef.current?.focus();
    const triggerEl = openBtnRef.current;

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setDrawerOpen(false);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      triggerEl?.focus?.();
    };
  }, [drawerOpen]);

  return (
    <div className={cn('min-h-screen bg-surface text-ink-primary flex flex-col font-sans', className)}>
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-toast focus:rounded-md focus:bg-accent-fill focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-accent-fill-fg"
      >
        Skip to main content
      </a>

      {/* Tablet Icon Rail (md..xl: 768px-1279px) */}
      <aside
        aria-label="Compact navigation"
        className="hidden md:flex xl:hidden flex-col w-14 bg-surface-raised border-r border-line-subtle fixed inset-y-0 left-0 z-sidebar"
      >
        <div className="h-12 px-2 border-b border-line-subtle flex items-center justify-center shrink-0">
          {brandCompact || brand}
        </div>
        <div className="flex-1 overflow-y-auto px-1.5 py-2.5">{sidebarContent(true)}</div>
        {sidebarFooter && (
          <div className="p-1.5 border-t border-line-subtle shrink-0">{sidebarFooter(true)}</div>
        )}
      </aside>

      {/* Desktop Full Sidebar (xl+: >=1280px) */}
      <aside
        aria-label="Primary sidebar"
        className="hidden xl:flex flex-col w-[260px] bg-surface-raised border-r border-line-subtle fixed inset-y-0 left-0 z-sidebar"
      >
        <div className="h-12 px-3.5 border-b border-line-subtle flex items-center shrink-0">
          {brand}
        </div>
        <div className="flex-1 overflow-y-auto px-2 py-2.5">{sidebarContent(false)}</div>
        {sidebarFooter && (
          <div className="p-2 border-t border-line-subtle shrink-0">{sidebarFooter(false)}</div>
        )}
      </aside>

      {/* Mobile Header (<768px) */}
      <header className="md:hidden sticky top-0 z-topbar h-12 px-3 border-b border-line-subtle bg-surface-raised flex items-center justify-between gap-3">
        <div className="min-w-0">{brand}</div>
        <div className="flex items-center gap-2 shrink-0">
          {mobileHeaderActions}
          <button
            ref={openBtnRef}
            type="button"
            onClick={() => setDrawerOpen(true)}
            aria-label="Open navigation menu"
            aria-expanded={drawerOpen}
            className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] rounded-md border border-line-control bg-surface-raised text-ink-secondary hover:text-ink-primary transition-colors"
          >
            <MenuIcon className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>
      </header>

      {/* Mobile Navigation Drawer */}
      {drawerOpen && (
        <div
          className="md:hidden fixed inset-0 z-drawer bg-surface/80 backdrop-blur-sm"
          onClick={() => setDrawerOpen(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Navigation menu"
            className="w-72 max-w-[85vw] h-full bg-surface-raised border-r border-line-default flex flex-col shadow-modal"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-14 px-4 border-b border-line-subtle flex items-center justify-between">
              <div>{brand}</div>
              <button
                ref={closeBtnRef}
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setDrawerOpen(false)}
                className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] rounded-md border border-line-control text-ink-secondary hover:text-ink-primary"
              >
                <X className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto px-3 py-3">{sidebarContent(false, closeDrawer)}</div>
            {sidebarFooter && (
              <div className="p-3 border-t border-line-subtle shrink-0">{sidebarFooter(false, closeDrawer)}</div>
            )}
          </div>
        </div>
      )}

      {/* Main Content Column */}
      <div className="flex-1 md:pl-14 xl:pl-[260px] flex flex-col min-w-0">
        <header className="hidden md:flex sticky top-0 z-topbar h-12 px-5 border-b border-line-subtle bg-surface-raised items-center justify-between gap-4 shrink-0">
          {topBar}
        </header>
        <main id="main-content" tabIndex={-1} className="flex-1 min-w-0">
          {children}
        </main>
      </div>
    </div>
  );
}
