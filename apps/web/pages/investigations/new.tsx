import React, { useState } from 'react';
import Head from 'next/head';
import { useRouter } from 'next/router';
import { Loader2 } from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import ErrorState from '../../src/components/ErrorState';
import UploadDropzone from '../../src/components/UploadDropzone';
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { Page } from '../../src/components/ui/Page';
import { ApiError } from '../../src/lib/api/client';
import { useUploadInvestigation } from '../../src/lib/hooks/useInvestigation';

export default function NewInvestigationPage() {
  const router = useRouter();
  const { mutate: uploadInvestigation, isPending: isLoading, isError, error } = useUploadInvestigation();
  const [queuedNotice, setQueuedNotice] = useState<string | null>(null);

  const handleUpload = async (file: File) => {
    setQueuedNotice(null);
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
    <AppShell routeLabel="Upload Email">
      <Head>
        <title>Upload Email — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="Upload Email"
          description="Submit a .eml or .msg file for header, indicator, and rule analysis."
        />

        <Page.Body>
          <Card>
            <Card.Body className="p-6">
              <UploadDropzone
                variant="card"
                onUpload={handleUpload}
                disabled={isLoading}
                statusMessage={queuedNotice}
              />
            </Card.Body>
          </Card>

          {isError && error && (
            <Card>
              <ErrorState
                title="Upload failed"
                message={error.message || 'Upload failed'}
                code={apiErr?.code}
                requestId={apiErr?.requestId}
              />
            </Card>
          )}

          {queuedNotice && (
            <Banner tone="info" title="Queued for analysis">
              {queuedNotice} Redirecting to live progress view…
            </Banner>
          )}

          {isLoading && (
            <div className="flex items-center gap-3 text-sm text-ink-secondary" role="status">
              <Loader2 className="w-4 h-4 text-accent motion-safe:animate-spin" aria-hidden="true" />
              <span>Uploading email artifact…</span>
            </div>
          )}
        </Page.Body>
      </Page.Frame>
    </AppShell>
  );
}
