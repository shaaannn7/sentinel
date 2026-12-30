import React, { useMemo, useState } from 'react';
import { Eye, FileText, Lock, ShieldCheck } from 'lucide-react';
import { useTheme } from '../lib/theme/ThemeContext';
import {
  buildSandboxedEmailSrcDoc,
  defangTextUrls,
  sanitizeAndDefangHtml,
} from '../lib/utils/security';
import { Banner } from './ui/Banner';
import { cn } from './ui/cn';

interface SafeEmailBodyProps {
  htmlBody?: string;
  textBody?: string;
  plainBody?: string;
}

/**
 * Sandboxed email body viewer.
 * Renders HTML strictly inside an opaque `sandbox=""` iframe via DOMPurify + `default-src 'none'` CSP,
 * blocking remote requests and scripts while neutralizing links in both HTML and plain-text views.
 */
export const SafeEmailBody: React.FC<SafeEmailBodyProps> = ({ htmlBody, textBody, plainBody }) => {
  const { resolvedTheme } = useTheme();
  const effectiveText = textBody || plainBody || '';
  const [viewMode, setViewMode] = useState<'html' | 'text'>(htmlBody ? 'html' : 'text');

  const sandboxedSrcDoc = useMemo(() => {
    if (!htmlBody) return '';
    const sanitized = sanitizeAndDefangHtml(htmlBody);
    return buildSandboxedEmailSrcDoc(sanitized, resolvedTheme);
  }, [htmlBody, resolvedTheme]);

  const defangedText = useMemo(() => defangTextUrls(effectiveText), [effectiveText]);

  if (!htmlBody && !effectiveText) {
    return <p className="text-ink-secondary text-sm">No body content available</p>;
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Banner tone="info" className="flex-1 min-w-[260px] py-2">
          <span className="flex items-center gap-2 text-xs text-ink-primary">
            <ShieldCheck className="w-4 h-4 text-status-success-fg shrink-0" aria-hidden="true" />
            <span>
              Remote content is blocked, scripts are stripped, links are neutralized, and attachments are never executed.
            </span>
          </span>
        </Banner>

        <div
          className="inline-flex items-center gap-1 bg-surface-elevated rounded-md p-1 border border-line-subtle shrink-0"
          role="group"
          aria-label="Message body format"
        >
          {htmlBody && (
            <button
              type="button"
              onClick={() => setViewMode('html')}
              aria-pressed={viewMode === 'html'}
              className={cn(
                'flex items-center gap-1.5 px-3 min-h-[34px] rounded text-xs font-medium transition-colors',
                viewMode === 'html'
                  ? 'bg-accent-fill text-accent-fill-fg font-semibold'
                  : 'text-ink-secondary hover:text-ink-primary',
              )}
            >
              <Eye className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Sandboxed HTML</span>
            </button>
          )}
          {effectiveText && (
            <button
              type="button"
              onClick={() => setViewMode('text')}
              aria-pressed={viewMode === 'text'}
              className={cn(
                'flex items-center gap-1.5 px-3 min-h-[34px] rounded text-xs font-medium transition-colors',
                viewMode === 'text'
                  ? 'bg-accent-fill text-accent-fill-fg font-semibold'
                  : 'text-ink-secondary hover:text-ink-primary',
              )}
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Plain Text</span>
            </button>
          )}
        </div>
      </div>

      {viewMode === 'html' && htmlBody ? (
        <div className="rounded-lg border border-line-subtle bg-surface-inset overflow-hidden">
          <div className="px-3 py-2 bg-surface-elevated border-b border-line-subtle flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-ink-muted">
            <span className="flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
              <span>iframe sandbox=&quot;&quot; · opaque origin</span>
            </span>
            <span>CSP: default-src &apos;none&apos; · no outbound requests</span>
          </div>
          <iframe
            title="Sandboxed email HTML preview"
            sandbox=""
            referrerPolicy="no-referrer"
            srcDoc={sandboxedSrcDoc}
            className="w-full min-h-[300px] bg-surface-inset border-0"
          />
        </div>
      ) : (
        <pre className="whitespace-pre-wrap break-words text-sm text-ink-secondary font-mono bg-surface-inset p-5 rounded-lg border border-line-subtle overflow-x-auto leading-relaxed">
          {defangedText}
        </pre>
      )}
    </div>
  );
};

export default SafeEmailBody;
