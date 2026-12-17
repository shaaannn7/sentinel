import React from 'react';

type VerdictType = 'benign' | 'suspicious' | 'phishing' | 'malicious' | 'unknown';
type StatusType = 'queued' | 'pending' | 'processing' | 'completed' | 'failed';

interface StatusBadgeProps {
  label: string;
  type: VerdictType | StatusType;
  size?: 'sm' | 'md' | 'lg';
}

const verdictColors: Record<VerdictType, string> = {
  benign: 'bg-verdict-benign-bg text-verdict-benign-fg border-verdict-benign-border',
  suspicious: 'bg-verdict-suspicious-bg text-verdict-suspicious-fg border-verdict-suspicious-border',
  phishing: 'bg-verdict-phishing-bg text-verdict-phishing-fg border-verdict-phishing-border',
  malicious: 'bg-verdict-malicious-bg text-verdict-malicious-fg border-verdict-malicious-border',
  unknown: 'bg-verdict-unknown-bg text-verdict-unknown-fg border-verdict-unknown-border',
};

const statusColors: Record<StatusType, string> = {
  queued: 'bg-status-info-bg text-status-info-fg border-status-info-border',
  pending: 'bg-surface-elevated text-ink-secondary border-line-default',
  processing: 'bg-status-info-bg text-status-info-fg border-status-info-border',
  completed: 'bg-status-success-bg text-status-success-fg border-status-success-border',
  failed: 'bg-status-error-bg text-status-error-fg border-status-error-border',
};

const sizeClasses = {
  sm: 'px-2 py-0.5 text-xs',
  md: 'px-2.5 py-1 text-sm',
  lg: 'px-3 py-1.5 text-base',
};

export default function StatusBadge({ label, type, size = 'md' }: StatusBadgeProps) {
  const colorClass =
    verdictColors[type as VerdictType] || statusColors[type as StatusType] || verdictColors.unknown;

  return (
    <span className={`inline-flex items-center font-medium border rounded-full ${sizeClasses[size]} ${colorClass}`}>
      {label}
    </span>
  );
}
