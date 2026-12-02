import React from 'react';
import { ShieldCheck, AlertTriangle, Flame, AlertOctagon, MailWarning, HelpCircle } from 'lucide-react';
import { ThreatCategory } from '../../lib/inbox/types';

interface ThreatBadgeProps {
  category: ThreatCategory | string;
  size?: 'sm' | 'md' | 'lg';
  showIcon?: boolean;
  className?: string;
}

export const ThreatBadge: React.FC<ThreatBadgeProps> = ({
  category,
  size = 'md',
  showIcon = true,
  className = '',
}) => {
  const safeCat = typeof category === 'string' && category ? category : 'Safe';
  const norm = safeCat.charAt(0).toUpperCase() + safeCat.slice(1).toLowerCase();

  let colorClasses = 'bg-slate-800/80 text-slate-300 border-slate-700';
  let Icon = HelpCircle;
  let label = norm;

  switch (norm) {
    case 'Safe':
    case 'Benign':
      colorClasses = 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60';
      Icon = ShieldCheck;
      label = 'Safe';
      break;
    case 'Suspicious':
      colorClasses = 'bg-amber-950/40 text-amber-300 border-amber-800/60';
      Icon = AlertTriangle;
      label = 'Suspicious';
      break;
    case 'Spam':
      colorClasses = 'bg-yellow-950/40 text-yellow-300 border-yellow-800/60';
      Icon = MailWarning;
      label = 'Spam';
      break;
    case 'Phishing':
      colorClasses = 'bg-orange-950/40 text-orange-300 border-orange-800/60';
      Icon = AlertOctagon;
      label = 'Phishing';
      break;
    case 'Malicious':
      colorClasses = 'bg-rose-950/50 text-rose-300 border-rose-800/70';
      Icon = Flame;
      label = 'Malicious';
      break;
  }

  const sizeClasses = {
    sm: 'text-[11px] px-2 py-0.5 gap-1',
    md: 'text-xs px-2.5 py-1 gap-1.5',
    lg: 'text-sm px-3.5 py-1.5 gap-2 font-semibold',
  }[size];

  const iconSizes = {
    sm: 'w-3 h-3',
    md: 'w-3.5 h-3.5',
    lg: 'w-4 h-4',
  }[size];

  return (
    <span
      className={`inline-flex items-center font-medium rounded-md border tracking-wide select-none ${colorClasses} ${sizeClasses} ${className}`}
      role="status"
      aria-label={`Classification: ${label}`}
    >
      {showIcon && <Icon className={`${iconSizes} flex-shrink-0`} aria-hidden="true" />}
      <span>{label}</span>
    </span>
  );
};

export default ThreatBadge;
