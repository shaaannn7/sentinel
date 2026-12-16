import React from 'react';
import { Dialog } from '../ui/Dialog';
import { KeyboardHint } from '../ui/KeyboardHint';

export interface ShortcutsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  canUpload: boolean;
}

interface ShortcutRow {
  keys: string | string[];
  separator?: string;
  label: string;
}

export function ShortcutsDialog({ open, onOpenChange, canUpload }: ShortcutsDialogProps) {
  const globalShortcuts: ShortcutRow[] = [
    { keys: ['g', 'o'], label: 'Go to Overview' },
    { keys: ['g', 'i'], label: 'Go to Investigations queue' },
    ...(canUpload ? [{ keys: 'u', label: 'Upload email artifact' }] : []),
    { keys: '/', label: 'Open Command Palette search (or Ctrl/Cmd + K)' },
    { keys: '?', label: 'Show keyboard shortcuts' },
    { keys: 'Esc', label: 'Close open dialog, menu, or drawer' },
  ];

  const listShortcuts: ShortcutRow[] = [
    { keys: ['j', 'k'], separator: '/', label: 'Move down or up across queue rows' },
    { keys: 'Enter', label: 'Open focused investigation' },
    { keys: 'x', label: 'Toggle row selection' },
  ];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <Dialog.Content className="max-w-lg">
        <Dialog.Header>
          <Dialog.Title>Keyboard Shortcuts</Dialog.Title>
          <Dialog.Description>
            Fast navigation and queue triage shortcuts. Disabled automatically while typing inside form inputs.
          </Dialog.Description>
        </Dialog.Header>

        <div className="space-y-5">
          <div className="space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">Global Navigation</h3>
            <ul className="divide-y divide-line-subtle rounded-lg border border-line-subtle bg-surface-inset/50">
              {globalShortcuts.map((item) => (
                <li key={item.label} className="flex items-center justify-between gap-4 px-3.5 py-2.5 text-sm">
                  <span className="text-ink-primary">{item.label}</span>
                  <KeyboardHint keys={item.keys} separator={item.separator} />
                </li>
              ))}
            </ul>
          </div>

          <div className="space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">Tables &amp; Lists</h3>
            <ul className="divide-y divide-line-subtle rounded-lg border border-line-subtle bg-surface-inset/50">
              {listShortcuts.map((item) => (
                <li key={item.label} className="flex items-center justify-between gap-4 px-3.5 py-2.5 text-sm">
                  <span className="text-ink-primary">{item.label}</span>
                  <KeyboardHint keys={item.keys} separator={item.separator} />
                </li>
              ))}
            </ul>
          </div>

          <p className="text-xs text-ink-muted">
            Working in the terminal? Run <code className="font-mono text-ink-secondary">./sentinel analyze &lt;file.eml&gt;</code> for deterministic CLI analysis.
          </p>
        </div>

        <Dialog.Footer>
          <Dialog.Close className="inline-flex items-center justify-center rounded-md border border-line-control bg-surface-elevated px-3.5 py-2 text-sm font-medium text-ink-primary hover:bg-surface-raised">
            Close
          </Dialog.Close>
        </Dialog.Footer>
      </Dialog.Content>
    </Dialog>
  );
}
