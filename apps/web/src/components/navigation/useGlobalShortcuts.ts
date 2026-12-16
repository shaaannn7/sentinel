import { useEffect, useRef } from 'react';
import { useRouter } from 'next/router';

export interface GlobalShortcutsOptions {
  onOpenSearch: () => void;
  onOpenHelp: () => void;
  canUpload: boolean;
  enabled?: boolean;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (target.isContentEditable) return true;
  const role = target.getAttribute('role');
  return role === 'textbox' || role === 'searchbox' || role === 'combobox';
}

function hasOpenModalDialog(): boolean {
  if (typeof document === 'undefined') return false;
  return document.querySelector('[role="dialog"][aria-modal="true"]') !== null;
}

/**
 * Coordinates global console keyboard shortcuts while remaining silent inside text inputs.
 * Shortcuts:
 *  - Ctrl/Cmd + K, or /: open command palette search
 *  - ?: open keyboard shortcuts reference
 *  - g then o: Overview
 *  - g then i: Investigations
 *  - u: Upload email (when role permits)
 */
export function useGlobalShortcuts({
  onOpenSearch,
  onOpenHelp,
  canUpload,
  enabled = true,
}: GlobalShortcutsOptions) {
  const router = useRouter();
  const chordPendingRef = useRef(false);
  const chordTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (!enabled) return;

    const clearChord = () => {
      chordPendingRef.current = false;
      if (chordTimerRef.current !== null) {
        window.clearTimeout(chordTimerRef.current);
        chordTimerRef.current = null;
      }
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        clearChord();
        onOpenSearch();
        return;
      }

      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (isEditableTarget(e.target) || hasOpenModalDialog()) return;

      const key = e.key.toLowerCase();

      if (chordPendingRef.current) {
        clearChord();
        if (key === 'o') {
          e.preventDefault();
          void router.push('/');
          return;
        }
        if (key === 'i') {
          e.preventDefault();
          void router.push('/investigations');
          return;
        }
      }

      if (e.key === '/' && !e.shiftKey) {
        e.preventDefault();
        onOpenSearch();
        return;
      }

      if (e.key === '?' || (e.shiftKey && key === '/')) {
        e.preventDefault();
        onOpenHelp();
        return;
      }

      if (key === 'g' && !e.shiftKey) {
        chordPendingRef.current = true;
        chordTimerRef.current = window.setTimeout(() => {
          chordPendingRef.current = false;
          chordTimerRef.current = null;
        }, 900);
        return;
      }

      if (key === 'u' && !e.shiftKey && canUpload) {
        e.preventDefault();
        void router.push('/investigations/new');
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      clearChord();
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [canUpload, enabled, onOpenHelp, onOpenSearch, router]);
}
