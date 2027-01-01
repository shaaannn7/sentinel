import { useEffect } from 'react';
import { useRouter } from 'next/router';
import AppShell from '../../src/components/AppShell';
import { Page } from '../../src/components/ui/Page';
import { Skeleton } from '../../src/components/ui/Skeleton';

const VALID_TABS = new Set([
  'overview',
  'email',
  'authentication',
  'indicators',
  'timeline',
  'graph',
  'report',
  'ai',
  'audit',
]);

/** Canonical investigation URL defaults to `/overview` or preserves `?tab=<tab>` deep links. */
export default function InvestigationPage() {
  const router = useRouter();
  const id = typeof router.query.id === 'string' ? router.query.id : undefined;
  const rawTab = typeof router.query.tab === 'string' ? router.query.tab.toLowerCase() : 'overview';
  const targetTab = VALID_TABS.has(rawTab) ? rawTab : 'overview';

  useEffect(() => {
    if (router.isReady && id) {
      void router.replace(`/investigations/${encodeURIComponent(id)}/${targetTab}`);
    }
  }, [id, router, targetTab]);

  return (
    <AppShell routeLabel="Investigation">
      <Page.Frame>
        <div className="space-y-4" role="status" aria-label="Loading investigation">
          <Skeleton className="h-8 w-64" />
          <Skeleton className="h-32 w-full" />
        </div>
      </Page.Frame>
    </AppShell>
  );
}
