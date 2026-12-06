import React, { useMemo, useState } from 'react';
import { Eye, FileText, Lock, ShieldCheck } from 'lucide-react';
import {
  buildSandboxedEmailSrcDoc,
  defangTextUrls,
  sanitizeAndDefangHtml,
} from '../lib/utils/security';

interface SafeEmailBodyProps {
  htmlBody?: string;
  textBody?: string;
  plainBody?: string;
}

export const SafeEmailBody: React.FC<SafeEmailBodyProps> = ({ htmlBody, textBody, plainBody }) => {
  const effectiveText = textBody || plainBody || '';
  const [viewMode, setViewMode] = useState<'html' | 'text'>(htmlBody ? 'html' : 'text');

  const sandboxedSrcDoc = useMemo(() => {
    if (!htmlBody) return '';
    const sanitized = sanitizeAndDefangHtml(htmlBody);
    return buildSandboxedEmailSrcDoc(sanitized);
  }, [htmlBody]);

  const defangedText = useMemo(() => defangTextUrls(effectiveText), [effectiveText]);

  if (!htmlBody && !effectiveText) {
    return <p className="text-text-secondary text-sm">No body content available</p>;
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg bg-bg-secondary/70 border border-border-default text-xs font-mono">
        <div className="flex items-center gap-2 text-accent-green">
          <ShieldCheck className="w-4 h-4 text-accent-green shrink-0" />
          <span>
            Sandboxed CSP iframe: scripts disabled, remote images blocked, links defanged, attachments never auto-rendered
          </span>
        </div>
        <div className="flex items-center gap-1 bg-bg-tertiary rounded p-0.5 border border-border-default">
          {htmlBody && (
            <button
              type="button"
              onClick={() => setViewMode('html')}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-xs transition-colors ${
                viewMode === 'html'
                  ? 'bg-accent-cyan text-bg-primary font-semibold'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              <Eye className="w-3.5 h-3.5" /> Sandboxed HTML
            </button>
          )}
          {effectiveText && (
            <button
              type="button"
              onClick={() => setViewMode('text')}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-xs transition-colors ${
                viewMode === 'text'
                  ? 'bg-accent-cyan text-bg-primary font-semibold'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              <FileText className="w-3.5 h-3.5" /> Plain Text
            </button>
          )}
        </div>
      </div>

      {viewMode === 'html' && htmlBody ? (
        <div className="rounded-lg border border-border-default bg-bg-tertiary overflow-hidden">
          <div className="px-3 py-1.5 bg-bg-primary/60 border-b border-border-default flex items-center justify-between text-[11px] font-mono text-text-muted">
            <span className="flex items-center gap-1.5">
              <Lock className="w-3 h-3 text-accent-cyan" /> iframe sandbox=&quot;&quot; (opaque origin)
            </span>
            <span>No outbound requests</span>
          </div>
          <iframe
            title="Sandboxed email HTML preview"
            sandbox=""
            referrerPolicy="no-referrer"
            srcDoc={sandboxedSrcDoc}
            className="w-full min-h-[280px] bg-[#0d1422] border-0"
          />
        </div>
      ) : (
        <pre className="whitespace-pre-wrap break-words text-sm text-text-secondary font-mono bg-bg-tertiary p-5 rounded-lg border border-border-default overflow-x-auto leading-relaxed">
          {defangedText}
        </pre>
      )}
    </div>
  );
};

export default SafeEmailBody;
