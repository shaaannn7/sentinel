import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';

interface ErrorStateProps {
  title?: string;
  message: string;
  code?: string;
  requestId?: string | null;
  onRetry?: () => void;
  className?: string;
}

export default function ErrorState({
  title = 'Request failed',
  message,
  code,
  requestId,
  onRetry,
  className,
}: ErrorStateProps) {
  return (
    <div role="alert" className={`text-center py-10 px-4 ${className || ''}`}>
      <div className="w-14 h-14 rounded-xl bg-status-error-bg border border-status-error-border flex items-center justify-center mx-auto mb-4 text-status-error-fg">
        <AlertCircle className="w-7 h-7" aria-hidden="true" />
      </div>
      <h3 className="text-lg font-medium text-ink-primary">{title}</h3>
      <p className="text-ink-secondary mt-1 max-w-md mx-auto text-sm">{message}</p>
      {(code || requestId) && (
        <p className="mt-2 font-mono text-xs text-ink-muted">
          {code ? `Code: ${code}` : ''}
          {code && requestId ? ' · ' : ''}
          {requestId ? `Request ID: ${requestId}` : ''}
        </p>
      )}
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="mt-5 inline-flex items-center gap-2 min-h-[36px] px-4 py-2 bg-accent/15 text-accent border border-accent/30 rounded-lg hover:bg-accent/25 transition-colors text-xs font-medium"
        >
          <RefreshCw className="w-4 h-4" aria-hidden="true" />
          Try Again
        </button>
      )}
    </div>
  );
}
