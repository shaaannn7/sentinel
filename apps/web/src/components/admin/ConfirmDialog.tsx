import React from 'react';
import { Dialog } from '../ui/Dialog';

export interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel: string;
  pending?: boolean;
  tone?: 'danger' | 'primary';
  onConfirm: () => unknown | Promise<unknown>;
}

/**
 * Shared confirmation dialog for destructive or key-rotating administrative actions.
 */
export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  pending = false,
  tone = 'danger',
  onConfirm,
}: ConfirmDialogProps) {
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!pending) onOpenChange(next);
      }}
    >
      <Dialog.Content>
        <Dialog.Header>
          <Dialog.Title>{title}</Dialog.Title>
          <Dialog.Description>{description}</Dialog.Description>
        </Dialog.Header>
        <Dialog.Footer>
          <button
            type="button"
            onClick={() => onOpenChange(false)}
            disabled={pending}
            className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary hover:bg-surface-raised transition-colors disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => void onConfirm()}
            disabled={pending}
            className={
              tone === 'danger'
                ? 'min-h-[36px] px-3.5 py-1.5 rounded-md border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg text-xs font-semibold hover:opacity-90 transition-opacity disabled:opacity-50'
                : 'min-h-[36px] px-3.5 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-xs font-semibold hover:bg-accent-fill-hover transition-colors disabled:opacity-50'
            }
          >
            {pending ? 'Working…' : confirmLabel}
          </button>
        </Dialog.Footer>
      </Dialog.Content>
    </Dialog>
  );
}
