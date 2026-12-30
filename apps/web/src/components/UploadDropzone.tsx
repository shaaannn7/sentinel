import React, { useEffect, useId, useRef, useState } from 'react';
import { FileUp, Loader2, ShieldCheck } from 'lucide-react';
import { Banner } from './ui/Banner';
import { cn } from './ui/cn';

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

export interface UploadDropzoneProps {
  onUpload: (file: File) => void | Promise<void>;
  disabled?: boolean;
  variant?: 'compact' | 'card';
  buttonLabel?: string;
  statusMessage?: string | null;
  className?: string;
}

function hasDraggedFiles(e: DragEvent): boolean {
  const types = e.dataTransfer?.types;
  if (!types) return false;
  return Array.from(types).includes('Files');
}

export default function UploadDropzone({
  onUpload,
  disabled = false,
  variant = 'card',
  buttonLabel = 'Upload email',
  statusMessage = null,
  className,
}: UploadDropzoneProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const dragDepthRef = useRef(0);
  const [isDraggingOverTarget, setIsDraggingOverTarget] = useState(false);
  const [isWindowDragging, setIsWindowDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const headingId = useId();
  const helperId = useId();

  useEffect(() => {
    if (disabled || typeof window === 'undefined') return;

    const handleDragEnter = (e: DragEvent) => {
      if (!hasDraggedFiles(e)) return;
      dragDepthRef.current += 1;
      setIsWindowDragging(true);
    };

    const handleDragOver = (e: DragEvent) => {
      if (!hasDraggedFiles(e)) return;
      e.preventDefault();
    };

    const handleDragLeave = (e: DragEvent) => {
      if (!hasDraggedFiles(e) && dragDepthRef.current === 0) return;
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) {
        setIsWindowDragging(false);
        setIsDraggingOverTarget(false);
      }
    };

    const handleDrop = () => {
      dragDepthRef.current = 0;
      setIsWindowDragging(false);
      setIsDraggingOverTarget(false);
    };

    window.addEventListener('dragenter', handleDragEnter);
    window.addEventListener('dragover', handleDragOver);
    window.addEventListener('dragleave', handleDragLeave);
    window.addEventListener('drop', handleDrop);

    return () => {
      window.removeEventListener('dragenter', handleDragEnter);
      window.removeEventListener('dragover', handleDragOver);
      window.removeEventListener('dragleave', handleDragLeave);
      window.removeEventListener('drop', handleDrop);
    };
  }, [disabled]);

  const handleFiles = async (files: FileList | null) => {
    if (disabled || !files || files.length === 0) return;
    const file = files[0];
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.eml') && !lower.endsWith('.msg')) {
      setError('Only .eml or .msg files are accepted');
      return;
    }
    if (file.size === 0) {
      setError('Selected email file is empty');
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setError('File exceeds maximum allowed size of 10 MB');
      return;
    }
    setError(null);
    setSelectedName(file.name);
    await onUpload(file);
  };

  const expanded = variant === 'card' || isWindowDragging || isDraggingOverTarget;

  return (
    <div
      onDragOver={(e) => {
        if (disabled) return;
        e.preventDefault();
        setIsDraggingOverTarget(true);
      }}
      onDragLeave={() => setIsDraggingOverTarget(false)}
      onDrop={(e) => {
        e.preventDefault();
        dragDepthRef.current = 0;
        setIsDraggingOverTarget(false);
        setIsWindowDragging(false);
        void handleFiles(e.dataTransfer.files);
      }}
      aria-labelledby={headingId}
      aria-describedby={helperId}
      className={cn(
        'rounded-lg border transition-all duration-base motion-reduce:transition-none',
        isDraggingOverTarget || isWindowDragging
          ? 'border-accent bg-accent/10 border-dashed'
          : 'border-line-subtle bg-surface-raised',
        expanded ? 'p-5 sm:p-6' : 'px-4 py-3',
        className,
      )}
    >
      <input
        ref={inputRef}
        type="file"
        accept=".eml,.msg"
        className="sr-only"
        tabIndex={-1}
        aria-label="Choose email file (.eml or .msg)"
        disabled={disabled}
        onChange={(e) => {
          void handleFiles(e.target.files);
          e.target.value = '';
        }}
      />

      {expanded ? (
        <div className="flex flex-col items-center text-center gap-3 py-2">
          <div className="w-9 h-9 rounded-md bg-surface-elevated border border-line-subtle flex items-center justify-center text-ink-secondary">
            {disabled ? (
              <Loader2 className="w-4 h-4 motion-safe:animate-spin" aria-hidden="true" />
            ) : (
              <FileUp className="w-4 h-4" aria-hidden="true" />
            )}
          </div>
          <div className="space-y-1">
            <div id={headingId} className="text-sm font-semibold text-ink-primary">
              {isWindowDragging || isDraggingOverTarget
                ? 'Drop email file to start analysis'
                : 'Analyze an email file'}
            </div>
            <p id={helperId} className="text-xs text-ink-secondary">
              Drag a <code className="font-mono text-ink-primary">.eml</code> or{' '}
              <code className="font-mono text-ink-primary">.msg</code> file (max 10 MB) or choose a file. Attachments are never executed.
            </p>
          </div>
          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            disabled={disabled}
            className="inline-flex items-center justify-center gap-2 min-h-[34px] rounded-md bg-accent-fill px-3.5 py-1.5 text-sm font-medium text-accent-fill-fg hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
          >
            <FileUp className="w-4 h-4" aria-hidden="true" />
            <span>{disabled ? 'Uploading email…' : buttonLabel}</span>
          </button>
        </div>
      ) : (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start sm:items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-md bg-surface-elevated border border-line-subtle flex items-center justify-center text-ink-secondary shrink-0">
              {disabled ? (
                <Loader2 className="w-4 h-4 motion-safe:animate-spin" aria-hidden="true" />
              ) : (
                <FileUp className="w-4 h-4" aria-hidden="true" />
              )}
            </div>
            <div className="min-w-0">
              <div id={headingId} className="text-sm font-medium text-ink-primary truncate">
                {disabled && selectedName
                  ? `Uploading ${selectedName}…`
                  : 'Submit an email for triage or drop a file anywhere'}
              </div>
              <p id={helperId} className="text-xs text-ink-muted flex items-center gap-1.5 flex-wrap">
                <ShieldCheck className="w-3.5 h-3.5 text-verdict-benign-accent shrink-0" aria-hidden="true" />
                <span>Accepts .eml or .msg (max 10 MB) · Attachments are never executed</span>
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            disabled={disabled}
            className="inline-flex items-center justify-center gap-2 min-h-[34px] rounded-md bg-accent-fill px-3.5 py-1.5 text-xs sm:text-sm font-medium text-accent-fill-fg hover:bg-accent-fill-hover transition-colors disabled:opacity-50 shrink-0"
          >
            <FileUp className="w-4 h-4" aria-hidden="true" />
            <span>{disabled ? 'Analyzing…' : 'Upload email'}</span>
          </button>
        </div>
      )}

      {statusMessage && (
        <p role="status" className="mt-2.5 text-xs text-status-info-fg">
          {statusMessage}
        </p>
      )}

      {error && (
        <div className="mt-3">
          <Banner tone="error">{error}</Banner>
        </div>
      )}
    </div>
  );
}
