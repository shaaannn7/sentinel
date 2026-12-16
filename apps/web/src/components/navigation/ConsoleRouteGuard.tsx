import React, { useEffect } from 'react';
import dynamic from 'next/dynamic';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { ShieldCheck } from 'lucide-react';
import { useAuth } from '../../lib/auth/AuthContext';
import { buildLoginHref } from '../../lib/auth/redirects';
import { checkRouteAccess, PUBLIC_ROUTES } from '../../lib/navigation/navConfig';

const ForbiddenShell = dynamic(
  () => import('./ForbiddenShell').then((mod) => mod.ForbiddenShell),
  {
    loading: () => (
      <main id="main-content" className="min-h-screen bg-surface text-ink-primary flex items-center justify-center p-6">
        <div role="status" className="text-sm text-ink-secondary">
          Checking permissions…
        </div>
      </main>
    ),
  },
);

/**
 * Enforces signed-in access and route-level RBAC before protected page components mount,
 * avoiding flashes of zeros, unauthorized API calls, or raw 403/401 error screens.
 */
export function ConsoleRouteGuard({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const { principal, isLoading, isAuthenticated, sessionExpired, hasPermission } = useAuth();
  const isPublic = PUBLIC_ROUTES.has(router.pathname);
  const canRenderProtected = isAuthenticated || sessionExpired;

  useEffect(() => {
    if (isPublic || isLoading) return;
    if (!canRenderProtected) {
      void router.replace(buildLoginHref(router.asPath));
    }
  }, [canRenderProtected, isLoading, isPublic, router]);

  if (isPublic) {
    return <>{children}</>;
  }

  if (isLoading) {
    return (
      <main
        id="main-content"
        className="min-h-screen bg-surface text-ink-primary flex items-center justify-center p-6"
      >
        <Head>
          <title>Loading Session — SENTINEL</title>
        </Head>
        <div
          role="status"
          aria-busy="true"
          className="flex items-center gap-3 rounded-lg border border-line-subtle bg-surface-raised px-5 py-3.5 text-sm text-ink-secondary shadow-subtle"
        >
          <ShieldCheck className="w-5 h-5 text-accent motion-safe:animate-pulse" aria-hidden="true" />
          <span>Verifying session…</span>
        </div>
      </main>
    );
  }

  if (!canRenderProtected) {
    return (
      <main
        id="main-content"
        className="min-h-screen bg-surface text-ink-primary flex items-center justify-center p-6"
      >
        <Head>
          <title>Sign In Required — SENTINEL</title>
        </Head>
        <div
          role="status"
          className="flex flex-col sm:flex-row items-center gap-4 rounded-lg border border-line-subtle bg-surface-raised px-6 py-4 text-sm text-ink-secondary shadow-subtle"
        >
          <span>Redirecting to sign in…</span>
          <Link
            href={buildLoginHref(router.asPath)}
            className="font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
          >
            Continue to Sign In
          </Link>
        </div>
      </main>
    );
  }

  const access = checkRouteAccess(router.pathname, hasPermission);
  if (!access.allowed && access.policy) {
    return (
      <ForbiddenShell
        routeLabel={access.policy.label}
        currentRole={principal?.role || 'viewer'}
        requiredRoleLabel={access.policy.requiredRoleLabel}
        requiredPermission={
          access.policy.requiredPermission || access.policy.requiredAnyPermissions?.join(', ')
        }
      />
    );
  }

  return <>{children}</>;
}
