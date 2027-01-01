import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { cn } from './cn';

export interface CopyButtonProps {
  value: string;
  label?: string;
  copiedLabel?: string;
  ariaLabel?: string;
  onCopy?: (copiedValue: string) => void;
  showText?: boolean;
  className?: string;
}

export function CopyButton({
  value,
  label = 'Copy',
  copiedLabel = 'Copied',
  ariaLabel,
  onCopy,
  showText = false,
  className,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      onCopy?.(value);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  return (
    <button
      type="button"
      onClick={(e) => void handleCopy(e)}
      aria-label={ariaLabel || (copied ? copiedLabel : label)}
      className={cn(
        'inline-flex items-center justify-center gap-1.5 rounded-md border border-line-control/70 bg-surface-raised px-2 py-1 text-xs font-medium text-ink-secondary hover:text-ink-primary hover:border-line-strong transition-colors min-h-[28px] min-w-[28px]',
        className,
      )}
    >
      {copied ? (
        <Check className="w-3.5 h-3.5 text-status-success-fg shrink-0" aria-hidden="true" />
      ) : (
        <Copy className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      )}
      {showText && <span>{copied ? copiedLabel : label}</span>}
    </button>
  );
}
