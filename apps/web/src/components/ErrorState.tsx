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
      <div className="w-14 h-14 rounded-xl bg-accent-red/10 border border-accent-red/20 flex items-center justify-center mx-auto mb-4 text-accent-red">
        <AlertCircle className="w-7 h-7" />
      </div>
      <h3 className="text-lg font-medium text-text-primary">{title}</h3>
      <p className="text-text-secondary mt-1 max-w-md mx-auto text-sm">{message}</p>
      {(code || requestId) && (
        <p className="mt-2 font-mono text-xs text-text-muted">
          {code ? `Code: ${code}` : ''}
          {code && requestId ? ' · ' : ''}
          {requestId ? `Request ID: ${requestId}` : ''}
        </p>
      )}
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="mt-5 inline-flex items-center gap-2 px-4 py-2 bg-accent-cyan/10 text-accent-cyan border border-accent-cyan/20 rounded-lg hover:bg-accent-cyan/20 transition-colors text-xs font-medium"
        >
          <RefreshCw className="w-4 h-4" />
          Try Again
        </button>
      )}
    </div>
  );
}
