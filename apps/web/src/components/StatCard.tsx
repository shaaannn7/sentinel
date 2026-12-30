import React from 'react';
import { BarChart3 } from 'lucide-react';

interface StatCardProps {
  label: string;
  value: string | number;
  change?: string;
  changeType?: 'positive' | 'negative' | 'neutral';
  icon?: React.ReactNode;
  trend?: React.ReactNode;
  children?: React.ReactNode;
}

export default function StatCard({
  label,
  value,
  change,
  changeType = 'neutral',
  icon,
  trend,
  children,
}: StatCardProps) {
  const changeColor = {
    positive: 'text-status-success-fg',
    negative: 'text-status-error-fg',
    neutral: 'text-ink-muted',
  }[changeType];

  return (
    <div className="glass-panel rounded-lg p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-ink-secondary text-xs font-medium">{label}</p>
          <p className="text-2xl font-semibold text-ink-primary mt-1 tabular-nums tracking-tight">
            {value}
          </p>
          {change && (
            <p className={`text-xs mt-1 flex items-center gap-1 ${changeColor}`}>
              {change}
            </p>
          )}
        </div>
        <div className="flex-shrink-0 w-8 h-8 rounded-md bg-surface-elevated border border-line-subtle flex items-center justify-center text-ink-secondary">
          {icon || <BarChart3 className="w-4 h-4" aria-hidden="true" />}
        </div>
      </div>
      {trend && <div className="mt-3 pt-3 border-t border-line-subtle">{trend}</div>}
      {children && <div className="mt-3">{children}</div>}
    </div>
  );
}
