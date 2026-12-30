import React from 'react';
import { FileText } from 'lucide-react';

interface EmptyStateProps {
  title: string;
  description?: string;
  icon?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
}

export default function EmptyState({ title, description, icon, action, className }: EmptyStateProps) {
  return (
    <div className={`text-center py-12 px-4 ${className || ''}`}>
      <div className="w-12 h-12 rounded-lg bg-surface-elevated border border-line-subtle flex items-center justify-center mx-auto mb-3 text-ink-muted">
        {icon || <FileText className="w-5 h-5" aria-hidden="true" />}
      </div>
      <h3 className="text-sm font-semibold text-ink-primary">{title}</h3>
      {description && (
        <p className="text-sm text-ink-secondary mt-1 max-w-xs mx-auto">{description}</p>
      )}
      {action && <div className="mt-6">{action}</div>}
    </div>
  );
}
