import React, { createContext, useCallback, useContext, useEffect, useId, useRef, useState } from 'react';
import { cn } from './cn';

interface MenuContextValue {
  open: boolean;
  setOpen: (next: boolean) => void;
  menuId: string;
  triggerRef: React.RefObject<HTMLButtonElement>;
  listRef: React.RefObject<HTMLDivElement>;
}

const MenuContext = createContext<MenuContextValue | null>(null);

function useMenuContext(name: string): MenuContextValue {
  const ctx = useContext(MenuContext);
  if (!ctx) throw new Error(`${name} must be used inside <Menu>`);
  return ctx;
}

function MenuRoot({ children, className }: { children: React.ReactNode; className?: string }) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return (
    <MenuContext.Provider value={{ open, setOpen, menuId, triggerRef, listRef }}>
      <div ref={rootRef} className={cn('relative inline-block text-left', className)}>
        {children}
      </div>
    </MenuContext.Provider>
  );
}

function MenuTrigger({
  children,
  className,
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  const { open, setOpen, menuId, triggerRef } = useMenuContext('Menu.Trigger');
  return (
    <button
      ref={triggerRef}
      type="button"
      aria-haspopup="menu"
      aria-expanded={open}
      aria-controls={open ? menuId : undefined}
      onClick={() => setOpen(!open)}
      onKeyDown={(e) => {
        if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
          if (!open) {
            e.preventDefault();
            setOpen(true);
          }
        }
      }}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border border-line-control bg-surface-raised px-3 py-1.5 text-sm font-medium text-ink-primary hover:bg-surface-elevated transition-colors min-h-[36px]',
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}

function MenuContent({
  children,
  align = 'right',
  side = 'bottom',
  className,
}: {
  children: React.ReactNode;
  align?: 'left' | 'right';
  side?: 'bottom' | 'top';
  className?: string;
}) {
  const { open, setOpen, menuId, listRef, triggerRef } = useMenuContext('Menu.Content');

  useEffect(() => {
    if (!open || !listRef.current) return;
    const items = Array.from(
      listRef.current.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not([disabled])'),
    );
    items[0]?.focus();
  }, [open, listRef]);

  const onKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (!listRef.current) return;
      const items = Array.from(
        listRef.current.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not([disabled])'),
      );
      if (items.length === 0) return;
      const idx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        items[(idx + 1) % items.length].focus();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        items[(idx - 1 + items.length) % items.length].focus();
      } else if (e.key === 'Home') {
        e.preventDefault();
        items[0].focus();
      } else if (e.key === 'End') {
        e.preventDefault();
        items[items.length - 1].focus();
      } else if (e.key === 'Tab') {
        setOpen(false);
        triggerRef.current?.focus();
      }
    },
    [listRef, setOpen, triggerRef],
  );

  if (!open) return null;

  return (
    <div
      id={menuId}
      ref={listRef}
      role="menu"
      onKeyDown={onKeyDown}
      className={cn(
        'absolute z-drawer min-w-[200px] rounded-lg border border-line-default bg-surface-raised p-1 shadow-modal',
        side === 'top' ? 'bottom-full mb-1.5' : 'mt-1.5',
        align === 'right' ? 'right-0' : 'left-0',
        className,
      )}
    >
      {children}
    </div>
  );
}

function MenuItem({
  children,
  onSelect,
  tone = 'default',
  disabled = false,
  className,
}: {
  children: React.ReactNode;
  onSelect?: () => void;
  tone?: 'default' | 'danger';
  disabled?: boolean;
  className?: string;
}) {
  const { setOpen, triggerRef } = useMenuContext('Menu.Item');

  return (
    <button
      type="button"
      role="menuitem"
      disabled={disabled}
      onClick={() => {
        onSelect?.();
        setOpen(false);
        triggerRef.current?.focus();
      }}
      className={cn(
        'w-full flex items-center gap-2 rounded-md px-2.5 py-2 text-left text-sm transition-colors disabled:opacity-50 disabled:cursor-not-allowed',
        tone === 'danger'
          ? 'text-verdict-malicious-fg hover:bg-verdict-malicious-bg focus-visible:bg-verdict-malicious-bg'
          : 'text-ink-primary hover:bg-surface-elevated focus-visible:bg-surface-elevated',
        className,
      )}
    >
      {children}
    </button>
  );
}

function MenuSeparator() {
  return <div role="separator" className="my-1 h-px bg-line-subtle" />;
}

export const Menu = Object.assign(MenuRoot, {
  Trigger: MenuTrigger,
  Content: MenuContent,
  Item: MenuItem,
  Separator: MenuSeparator,
});
