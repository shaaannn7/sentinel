import React from 'react';

type SeverityType = 'low' | 'medium' | 'high' | 'critical';

interface SeverityBadgeProps {
  label: string;
  severity: SeverityType;
  size?: 'sm' | 'md' | 'lg';
  showDot?: boolean;
}

const severityColors: Record<SeverityType, string> = {
  low: 'bg-verdict-benign-bg text-verdict-benign-fg border-verdict-benign-border',
  medium: 'bg-verdict-suspicious-bg text-verdict-suspicious-fg border-verdict-suspicious-border',
  high: 'bg-verdict-phishing-bg text-verdict-phishing-fg border-verdict-phishing-border',
  critical: 'bg-verdict-malicious-bg text-verdict-malicious-fg border-verdict-malicious-border',
};

const sizeClasses = {
  sm: 'px-2 py-0.5 text-xs',
  md: 'px-2.5 py-1 text-sm',
  lg: 'px-3 py-1.5 text-base',
};

export default function SeverityBadge({
  label,
  severity,
  size = 'md',
  showDot = true,
}: SeverityBadgeProps) {
  const colorClass = severityColors[severity];

  return (
    <span className={`inline-flex items-center gap-1.5 font-medium border rounded-md ${sizeClasses[size]} ${colorClass}`}>
      {showDot && <span className="w-1.5 h-1.5 rounded-full bg-current opacity-85" aria-hidden="true" />}
      <span>{label}</span>
    </span>
  );
}
