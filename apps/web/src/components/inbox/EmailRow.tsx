import React from 'react';
import { Paperclip, Star, ShieldAlert } from 'lucide-react';
import { InboxEmail } from '../../lib/inbox/types';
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
  const formatTime = (isoString: string) => {
    try {
      const d = new Date(isoString);
      const now = new Date();
      const isToday = d.toDateString() === now.toDateString();
      if (isToday) {
        return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      }
      return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    } catch {
      return '';
    }
  };

  const isHighThreat = email.riskScore >= 50;

  return (
    <div
      role="button"
      tabIndex={0}
      onClick={() => onSelect(email)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(email);
        }
      }}
      aria-pressed={isSelected}
      className={`group relative flex flex-col p-3.5 transition-all cursor-pointer border-b border-border-default/70 outline-none text-left font-sans select-none ${
        isSelected
          ? 'bg-[#151D28] border-l-[3px] border-l-accent-cyan shadow-[inset_0_1px_0_rgba(255,255,255,0.04)]'
          : 'bg-bg-secondary hover:bg-[#121922] hover:border-l-[2px] hover:border-l-border-strong'
      } ${!email.isRead ? 'font-medium' : 'text-text-secondary'}`}
    >
      {/* Top line: Sender + Threat Category + Timestamp */}
      <div className="flex items-center justify-between gap-2 mb-1.5">
        <div className="flex items-center gap-2 min-w-0">
          {!email.isRead && (
            <span
              className="w-2 h-2 rounded-full bg-accent-cyan flex-shrink-0 telemetry-beacon"
              title="Unread message"
              aria-label="Unread message"
            />
          )}
          <span
            className={`text-xs truncate font-medium ${
              !email.isRead ? 'text-text-primary font-bold' : 'text-text-secondary'
            }`}
          >
            {email.senderName}
          </span>
          {email.isDemo && (
            <span className="text-[9px] px-1 py-0.2 rounded bg-bg-primary text-text-muted font-mono border border-border-default flex-shrink-0">
              DEMO
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 flex-shrink-0">
          <ThreatBadge category={email.displayCategory} size="sm" />
          <span className="text-[10px] font-mono text-text-muted whitespace-nowrap">
            {formatTime(email.date)}
          </span>
        </div>
      </div>

      {/* Middle line: Subject + Attachment indicator */}
      <div className="flex items-center gap-2 mb-1">
        <h4
          className={`text-xs truncate flex-1 leading-snug ${
            !email.isRead ? 'text-text-primary font-semibold' : 'text-text-secondary group-hover:text-text-primary'
          }`}
        >
          {email.subject}
        </h4>
        {email.hasAttachments && (
          <span title="Contains attachment" className="flex-shrink-0">
            <Paperclip
              className="w-3.5 h-3.5 text-accent-cyan"
              aria-label="Contains attachment"
            />
          </span>
        )}
      </div>

      {/* Bottom line: Preview snippet + Threat Score badge */}
      <div className="flex items-center justify-between gap-3 text-xs text-text-muted">
        <p className="truncate flex-1 text-[11px] leading-relaxed text-text-muted/90">
          {email.preview}
        </p>

        <div className="flex items-center gap-2 flex-shrink-0 font-mono">
          {isHighThreat ? (
            <span className="inline-flex items-center gap-1 text-[10px] px-1.5 py-0.2 rounded bg-rose-950/70 text-rose-300 border border-rose-800 font-bold">
              <ShieldAlert className="w-3 h-3 text-rose-400" />
              <span>{email.riskScore}</span>
            </span>
          ) : (
            <span className="text-[10px] text-text-muted/80">
              {email.riskScore} PTS
            </span>
          )}

          {onToggleStar && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onToggleStar(e, email);
              }}
              className={`p-1 rounded hover:text-amber-400 transition-colors ${
                email.isStarred ? 'text-amber-400' : 'text-text-muted opacity-0 group-hover:opacity-100'
              }`}
              aria-label={email.isStarred ? 'Unstar message' : 'Star message'}
            >
              <Star className="w-3.5 h-3.5 fill-current" />
            </button>
          )}
        </div>
      </div>
    </div>
  );
};

export default EmailRow;
