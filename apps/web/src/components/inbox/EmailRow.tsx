import React from 'react';
import { Paperclip, ShieldAlert, Star } from 'lucide-react';
import { InboxEmail } from '../../lib/inbox/types';
import { RelativeTime } from '../ui/RelativeTime';
import { cn } from '../ui/cn';
import ThreatBadge from './ThreatBadge';

interface EmailRowProps {
  email: InboxEmail;
  isSelected: boolean;
  onSelect: (email: InboxEmail) => void;
  onToggleStar?: (e: React.MouseEvent, email: InboxEmail) => void;
}

export const EmailRow: React.FC<EmailRowProps> = ({
  email,
  isSelected,
  onSelect,
  onToggleStar,
}) => {
  const isHighThreat = email.riskScore >= 50;

  return (
    <div
      className={cn(
        'group relative flex items-stretch border-b border-line-subtle border-l-[3px] transition-colors',
        isSelected
          ? 'bg-surface-elevated border-l-accent'
          : 'bg-surface-raised border-l-transparent hover:bg-surface-elevated/70 hover:border-l-line-strong',
      )}
    >
      <button
        type="button"
        onClick={() => onSelect(email)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onSelect(email);
          }
        }}
        aria-pressed={isSelected}
        className="flex-1 min-w-0 flex flex-col p-3.5 text-left outline-none select-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus-ring"
      >
        <span className="flex items-center justify-between gap-2 mb-1.5 w-full">
          <span className="flex items-center gap-2 min-w-0">
            {!email.isRead && (
              <span
                className="w-2 h-2 rounded-full bg-accent shrink-0"
                title="Unread message"
                aria-label="Unread message"
              />
            )}
            <span
              className={cn(
                'text-xs truncate',
                !email.isRead ? 'text-ink-primary font-semibold' : 'text-ink-secondary font-medium',
              )}
            >
              {email.senderName}
            </span>
            {email.isDemo && (
              <span className="text-xs px-1.5 py-0.5 rounded bg-surface-inset text-ink-muted font-mono border border-line-subtle shrink-0">
                DEMO
              </span>
            )}
          </span>

          <span className="flex items-center gap-2 shrink-0">
            <ThreatBadge category={email.displayCategory} size="sm" />
            <RelativeTime
              iso={email.date}
              showTooltip={false}
              className="text-xs text-ink-muted whitespace-nowrap"
            />
          </span>
        </span>

        <span className="flex items-center gap-2 mb-1 w-full">
          <span
            className={cn(
              'text-sm truncate flex-1 leading-snug block',
              !email.isRead
                ? 'text-ink-primary font-semibold'
                : 'text-ink-secondary group-hover:text-ink-primary',
            )}
          >
            {email.subject}
          </span>
          {email.hasAttachments && (
            <span title="Contains attachment" className="shrink-0">
              <Paperclip className="w-3.5 h-3.5 text-accent" aria-label="Contains attachment" />
            </span>
          )}
        </span>

        <span className="flex items-center justify-between gap-3 text-xs text-ink-muted w-full">
          <span className="truncate flex-1 text-xs leading-relaxed text-ink-secondary block">
            {email.preview}
          </span>

          <span className="flex items-center gap-1.5 shrink-0 font-mono">
            {isHighThreat ? (
              <span className="inline-flex items-center gap-1 text-xs px-1.5 py-0.5 rounded bg-verdict-malicious-bg text-verdict-malicious-fg border border-verdict-malicious-border font-semibold tabular-nums">
                <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                <span>{email.riskScore}</span>
              </span>
            ) : (
              <span className="text-xs text-ink-muted tabular-nums">{email.riskScore}/100</span>
            )}
          </span>
        </span>
      </button>

      {onToggleStar && (
        <div className="flex items-end pb-3 pr-2.5 shrink-0">
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onToggleStar(e, email);
            }}
            className={cn(
              'p-1 rounded min-w-[28px] min-h-[28px] inline-flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring',
              email.isStarred
                ? 'text-status-warning-fg'
                : 'text-ink-muted opacity-70 hover:text-status-warning-fg hover:opacity-100',
            )}
            aria-label={email.isStarred ? 'Unstar message' : 'Star message'}
          >
            <Star className={cn('w-3.5 h-3.5', email.isStarred && 'fill-current')} aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
};

export default EmailRow;
