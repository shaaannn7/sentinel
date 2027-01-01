import React from 'react';
import { AlertOctagon, AlertTriangle, Flame, HelpCircle, MailWarning, ShieldCheck } from 'lucide-react';
import { ThreatCategory } from '../../lib/inbox/types';
import { cn } from '../ui/cn';

interface ThreatBadgeProps {
  category: ThreatCategory | string;
  size?: 'sm' | 'md' | 'lg';
  showIcon?: boolean;
  className?: string;
}

const STYLE_MAP: Record<string, { classes: string; Icon: React.ComponentType<{ className?: string }>; label: string }> = {
  Safe: {
    classes: 'bg-surface-elevated text-ink-secondary border-line-subtle border-l-2 border-l-verdict-benign-accent',
    Icon: ShieldCheck,
    label: 'Safe',
  },
  Benign: {
    classes: 'bg-surface-elevated text-ink-secondary border-line-subtle border-l-2 border-l-verdict-benign-accent',
    Icon: ShieldCheck,
    label: 'Safe',
  },
  Suspicious: {
    classes: 'bg-verdict-suspicious-bg text-verdict-suspicious-fg border-verdict-suspicious-border border-l-2 border-l-verdict-suspicious-accent',
    Icon: AlertTriangle,
    label: 'Suspicious',
  },
  Spam: {
    classes: 'bg-status-warning-bg text-status-warning-fg border-status-warning-border border-l-2 border-l-verdict-suspicious-accent',
    Icon: MailWarning,
    label: 'Spam',
  },
  Phishing: {
    classes: 'bg-verdict-phishing-bg text-verdict-phishing-fg border-verdict-phishing-border border-l-2 border-l-verdict-phishing-accent',
    Icon: AlertOctagon,
    label: 'Phishing',
  },
  Malicious: {
    classes: 'bg-verdict-malicious-bg text-verdict-malicious-fg border-verdict-malicious-border border-l-2 border-l-verdict-malicious-accent',
    Icon: Flame,
    label: 'Malicious',
  },
};

export const ThreatBadge: React.FC<ThreatBadgeProps> = ({
  category,
  size = 'md',
  showIcon = true,
  className = '',
}) => {
  const safeCat = typeof category === 'string' && category ? category : 'Safe';
  const norm = safeCat.charAt(0).toUpperCase() + safeCat.slice(1).toLowerCase();
  const cfg = STYLE_MAP[norm] || {
    classes: 'bg-verdict-unknown-bg text-verdict-unknown-fg border-verdict-unknown-border',
    Icon: HelpCircle,
    label: norm,
  };
  const Icon = cfg.Icon;

  const sizeClasses = {
    sm: 'text-xs px-2 py-0.5 gap-1',
    md: 'text-xs px-2.5 py-1 gap-1.5',
    lg: 'text-sm px-3 py-1 gap-2 font-semibold',
  }[size];

  const iconSizes = {
    sm: 'w-3 h-3',
    md: 'w-3.5 h-3.5',
    lg: 'w-4 h-4',
  }[size];

  return (
    <span
      className={cn(
        'inline-flex items-center font-medium rounded-md border select-none whitespace-nowrap',
        cfg.classes,
        sizeClasses,
        className,
      )}
      role="status"
      aria-label={`Classification: ${cfg.label}`}
    >
      {showIcon && <Icon className={cn(iconSizes, 'shrink-0')} aria-hidden="true" />}
      <span>{cfg.label}</span>
    </span>
  );
};

export default ThreatBadge;
