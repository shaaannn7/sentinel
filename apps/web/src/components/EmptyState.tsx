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
      <div className="w-16 h-16 rounded-xl bg-surface-elevated border border-line-subtle flex items-center justify-center mx-auto mb-4 text-ink-muted">
        {icon || <FileText className="w-7 h-7" aria-hidden="true" />}
      </div>
      <h3 className="text-lg font-medium text-ink-primary">{title}</h3>
      {description && (
        <p className="text-sm text-ink-secondary mt-1 max-w-xs mx-auto">{description}</p>
      )}
      {action && <div className="mt-6">{action}</div>}
    </div>
  );
}
