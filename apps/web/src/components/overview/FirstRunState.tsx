import React from 'react';
import Link from 'next/link';
import { MailPlus, Plug } from 'lucide-react';
import { Card } from '../ui/Card';
import UploadDropzone from '../UploadDropzone';

export interface FirstRunStateProps {
  canUpload: boolean;
  canManageConnectors: boolean;
  onUpload: (file: File) => void | Promise<void>;
  uploading: boolean;
}

export function FirstRunState({
  canUpload,
  canManageConnectors,
  onUpload,
  uploading,
}: FirstRunStateProps) {
  return (
    <Card>
      <Card.Body className="p-6 sm:p-8 space-y-6">
        <div className="max-w-xl space-y-2">
          <div className="w-10 h-10 rounded-lg bg-accent/15 border border-accent/30 flex items-center justify-center text-accent">
            <MailPlus className="w-5 h-5" aria-hidden="true" />
          </div>
          <h2 className="text-lg font-semibold text-ink-primary">No emails analyzed yet</h2>
          <p className="text-sm text-ink-secondary leading-relaxed">
            Your tenant has zero investigations so far. Upload an email artifact to inspect authentication headers, defanged URLs, and rule evidence.
          </p>
        </div>

        {canUpload ? (
          <div className="space-y-4">
            <UploadDropzone
              variant="card"
              buttonLabel="Upload your first email"
              onUpload={onUpload}
              disabled={uploading}
              statusMessage={uploading ? 'Uploading and analyzing email…' : null}
            />
            {canManageConnectors && (
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <p className="text-xs text-ink-muted">
                  Prefer continuous ingestion from Microsoft 365 or IMAP?
                </p>
                <Link
                  href="/admin"
                  className="inline-flex items-center gap-2 min-h-[36px] rounded-md border border-line-control bg-surface-elevated px-3.5 py-1.5 text-sm font-medium text-ink-primary hover:bg-surface-raised transition-colors"
                >
                  <Plug className="w-4 h-4" aria-hidden="true" />
                  <span>Connect a mailbox</span>
                </Link>
              </div>
            )}
          </div>
        ) : (
          <p className="text-sm text-ink-secondary">
            Your current role has read-only access. Ask an analyst or administrator to upload an email or configure a mailbox connector.
          </p>
        )}
      </Card.Body>
    </Card>
  );
}
