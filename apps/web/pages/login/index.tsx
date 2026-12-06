import React, { useEffect, useState } from 'react';
import Head from 'next/head';
import { useRouter } from 'next/router';
import { AlertCircle, Key, Lock, LogIn, ShieldCheck } from 'lucide-react';
import { ApiError, api } from '../../src/lib/api/client';
import { useAuth } from '../../src/lib/auth/AuthContext';

export default function LoginPage() {
  const router = useRouter();
  const { isAuthenticated, loginWithPassword, loginWithApiKey, refreshPrincipal } = useAuth();

  const [mode, setMode] = useState<'password' | 'apikey'>('password');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [tenantSlug, setTenantSlug] = useState('default');
  const [totpCode, setTotpCode] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [requestId, setRequestId] = useState<string | null>(null);

  useEffect(() => {
    const code = typeof router.query.code === 'string' ? router.query.code : '';
    const state = typeof router.query.state === 'string' ? router.query.state : '';
    if (!code || !state) return;

    let cancelled = false;
    Promise.resolve()
      .then(() => {
        if (!cancelled) {
          setSubmitting(true);
          setErrorMessage(null);
        }
        return api.auth.oidcCallback(code, state);
      })
      .then(() => refreshPrincipal())
      .then(() => {
        if (!cancelled) {
          void router.replace('/');
        }
      })
      .catch((err) => {
        if (!cancelled) {
          if (err instanceof ApiError) {
            setErrorMessage(err.message);
            setErrorCode(err.code);
            setRequestId(err.requestId);
          } else {
            setErrorMessage(err instanceof Error ? err.message : 'OIDC authentication failed');
          }
        }
      })
      .finally(() => {
        if (!cancelled) setSubmitting(false);
      });

    return () => {
      cancelled = true;
    };
  }, [refreshPrincipal, router]);

  useEffect(() => {
    if (isAuthenticated) {
      const next = typeof router.query.next === 'string' && router.query.next.startsWith('/') ? router.query.next : '/';
      void router.replace(next);
    }
  }, [isAuthenticated, router]);

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setErrorMessage(null);
    setErrorCode(null);
    setRequestId(null);

    try {
      await loginWithPassword({
        email: email.trim(),
        password,
        tenant_slug: tenantSlug.trim() || 'default',
        totp_code: totpCode.trim() ? totpCode.trim() : null,
      });
      const next = typeof router.query.next === 'string' && router.query.next.startsWith('/') ? router.query.next : '/';
      await router.push(next);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMessage(err.message);
        setErrorCode(err.code);
        setRequestId(err.requestId);
      } else {
        setErrorMessage(err instanceof Error ? err.message : 'Authentication failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleApiKeySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setErrorMessage(null);
    setErrorCode(null);
    setRequestId(null);

    try {
      await loginWithApiKey(apiKey);
      const next = typeof router.query.next === 'string' && router.query.next.startsWith('/') ? router.query.next : '/';
      await router.push(next);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMessage(err.message);
        setErrorCode(err.code);
        setRequestId(err.requestId);
      } else {
        setErrorMessage(err instanceof Error ? err.message : 'API key authentication failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleOidcLaunch = async () => {
    setSubmitting(true);
    setErrorMessage(null);
    setErrorCode(null);
    setRequestId(null);
    try {
      const res = await api.auth.oidcLogin(tenantSlug.trim() || 'default');
      window.location.assign(res.authorization_url);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMessage(err.message);
        setErrorCode(err.code);
        setRequestId(err.requestId);
      } else {
        setErrorMessage(err instanceof Error ? err.message : 'Unable to initiate OIDC SSO');
      }
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-bg-primary text-text-primary flex items-center justify-center p-4">
      <Head>
        <title>Sign In — SENTINEL</title>
      </Head>

      <div className="w-full max-w-md rounded-2xl border border-border-default bg-bg-secondary p-6 md:p-8 shadow-2xl space-y-6">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-accent-cyan/10 border border-accent-cyan/30 flex items-center justify-center text-accent-cyan">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-text-primary">SENTINEL Console</h1>
            <p className="text-xs text-text-muted font-mono">Tenant-isolated session authentication</p>
          </div>
        </div>

        <div className="flex rounded-lg border border-border-default bg-bg-primary p-1 text-xs font-medium">
          <button
            type="button"
            onClick={() => setMode('password')}
            className={`flex-1 flex items-center justify-center gap-1.5 py-2 rounded-md transition-colors ${
              mode === 'password'
                ? 'bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30'
                : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            <Lock className="w-3.5 h-3.5" /> Account / SSO
          </button>
          <button
            type="button"
            onClick={() => setMode('apikey')}
            className={`flex-1 flex items-center justify-center gap-1.5 py-2 rounded-md transition-colors ${
              mode === 'apikey'
                ? 'bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30'
                : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            <Key className="w-3.5 h-3.5" /> API Key Fallback
          </button>
        </div>

        {errorMessage && (
          <div
            role="alert"
            className="rounded-lg border border-accent-red/30 bg-accent-red/10 p-3 text-xs text-accent-red space-y-1"
          >
            <div className="flex items-center gap-2 font-semibold">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{errorMessage}</span>
            </div>
            {(errorCode || requestId) && (
              <div className="font-mono text-[11px] text-text-muted">
                {errorCode ? `Code: ${errorCode}` : ''}
                {errorCode && requestId ? ' · ' : ''}
                {requestId ? `Request ID: ${requestId}` : ''}
              </div>
            )}
          </div>
        )}

        {mode === 'password' ? (
          <form onSubmit={handlePasswordSubmit} className="space-y-4">
            <div>
              <label htmlFor="login-tenant" className="block text-xs font-medium text-text-secondary mb-1">
                Tenant Slug
              </label>
              <input
                id="login-tenant"
                type="text"
                value={tenantSlug}
                onChange={(e) => setTenantSlug(e.target.value)}
                required
                className="w-full rounded-lg border border-border-default bg-bg-primary px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-cyan"
                placeholder="default"
              />
            </div>

            <div>
              <label htmlFor="login-email" className="block text-xs font-medium text-text-secondary mb-1">
                Email Address
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="w-full rounded-lg border border-border-default bg-bg-primary px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-cyan"
                placeholder="analyst@example.org"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-medium text-text-secondary mb-1">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full rounded-lg border border-border-default bg-bg-primary px-3 py-2 text-sm text-text-primary focus:outline-none focus:border-accent-cyan"
              />
            </div>

            <div>
              <label htmlFor="login-totp" className="block text-xs font-medium text-text-secondary mb-1">
                TOTP MFA Code (if enrolled)
              </label>
              <input
                id="login-totp"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                className="w-full rounded-lg border border-border-default bg-bg-primary px-3 py-2 text-sm font-mono text-text-primary focus:outline-none focus:border-accent-cyan"
                placeholder="123456"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold py-2.5 text-sm hover:bg-accent-cyan/90 transition-colors disabled:opacity-50"
            >
              <LogIn className="w-4 h-4" />
              {submitting ? 'Signing in...' : 'Sign In'}
            </button>

            <div className="pt-2 border-t border-border-default">
              <button
                type="button"
                onClick={handleOidcLaunch}
                disabled={submitting}
                className="w-full rounded-lg border border-border-default bg-bg-tertiary hover:bg-bg-hover py-2 text-xs font-medium text-text-primary transition-colors disabled:opacity-50"
              >
                Continue with OIDC SSO
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleApiKeySubmit} className="space-y-4">
            <div>
              <label htmlFor="login-apikey" className="block text-xs font-medium text-text-secondary mb-1">
                Tenant API Key
              </label>
              <input
                id="login-apikey"
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                required
                className="w-full rounded-lg border border-border-default bg-bg-primary px-3 py-2 text-sm font-mono text-text-primary focus:outline-none focus:border-accent-cyan"
                placeholder="snt_..."
              />
              <p className="mt-1.5 text-[11px] text-text-muted">
                Stored only in browser sessionStorage for this tab and cleared on sign out.
              </p>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold py-2.5 text-sm hover:bg-accent-cyan/90 transition-colors disabled:opacity-50"
            >
              <Key className="w-4 h-4" />
              {submitting ? 'Verifying...' : 'Authenticate with API Key'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
