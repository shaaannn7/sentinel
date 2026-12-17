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
    <div className="glass-panel rounded-xl p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-ink-secondary text-sm font-medium">{label}</p>
          <p className="text-2xl font-semibold text-ink-primary mt-1 font-mono tabular-nums tracking-tight">
            {value}
          </p>
          {change && (
            <p className={`text-xs mt-1 flex items-center gap-1 ${changeColor}`}>
              {change}
            </p>
          )}
        </div>
        <div className="flex-shrink-0 w-10 h-10 rounded-lg bg-accent/15 border border-accent/25 flex items-center justify-center text-accent">
          {icon || <BarChart3 className="w-5 h-5" aria-hidden="true" />}
        </div>
      </div>
      {trend && <div className="mt-4 pt-4 border-t border-line-subtle">{trend}</div>}
      {children && <div className="mt-4">{children}</div>}
    </div>
  );
}
