import React, { useState } from 'react';
import { useRouter } from 'next/router';
import AppShell from '../../src/components/AppShell';
import UploadDropzone from '../../src/components/UploadDropzone';
import PageHeader from '../../src/components/PageHeader';
import ErrorState from '../../src/components/ErrorState';
import { ApiError } from '../../src/lib/api/client';
import { useUploadInvestigation } from '../../src/lib/hooks/useInvestigation';

export default function NewInvestigationPage() {
  const router = useRouter();
  const { mutate: uploadInvestigation, isPending: isLoading, isError, error } = useUploadInvestigation();
  const [fileError, setFileError] = useState<string | null>(null);
  const [queuedNotice, setQueuedNotice] = useState<string | null>(null);

  const handleUpload = async (file: File) => {
    setFileError(null);
    setQueuedNotice(null);
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.eml') && !lower.endsWith('.msg')) {
      setFileError('Only .eml or .msg files are accepted');
      return;
    }
    uploadInvestigation(file, {
      onSuccess: (result) => {
        if (result.status === 'queued') {
          setQueuedNotice(`Queued ${result.externalId} for background worker analysis.`);
        }
        void router.push(`/investigations/${encodeURIComponent(result.investigationId)}/overview`);
      },
    });
  };

  const apiErr = error instanceof ApiError ? error : null;

  return (
    <AppShell>
      <div className="mx-auto max-w-5xl px-4 md:px-6 py-6">
        <PageHeader
          title="New Investigation"
          description="Upload a raw .eml or .msg artifact for deterministic & forensic analysis"
        />

        <div className="space-y-6">
          <div className="rounded-lg border border-border-default bg-bg-secondary p-6">
            <UploadDropzone onUpload={handleUpload} disabled={isLoading} />
          </div>

          {fileError && (
            <div role="alert" className="rounded-lg border border-accent-red/20 bg-accent-red/10 p-4">
              <p className="text-accent-red text-sm">{fileError}</p>
            </div>
          )}

          {isError && error && (
            <ErrorState
              title="Upload failed"
              message={error.message || 'Upload failed'}
              code={apiErr?.code}
              requestId={apiErr?.requestId}
            />
          )}

          {queuedNotice && (
            <div role="status" className="rounded-lg border border-accent-cyan/30 bg-accent-cyan/10 p-4 text-sm text-accent-cyan font-mono">
              {queuedNotice} Redirecting to live progress view...
            </div>
          )}

          {isLoading && (
            <div className="flex items-center gap-3" role="status">
              <div className="w-5 h-5 border-2 border-accent-cyan border-t-transparent rounded-full animate-spin" />
              <p className="text-text-secondary">Uploading email artifact...</p>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
