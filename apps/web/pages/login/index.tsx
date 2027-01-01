import React, { useEffect, useId, useState } from 'react';
import Head from 'next/head';
import { useRouter } from 'next/router';
import { Key, Lock, LogIn, ShieldCheck } from 'lucide-react';
import { ApiError, api } from '../../src/lib/api/client';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { sanitizeNextPath } from '../../src/lib/auth/redirects';
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { ThemeSwitch } from '../../src/components/ui/ThemeSwitch';
import { cn } from '../../src/components/ui/cn';

interface LoginErrorState {
  title: string;
  message: string;
  tone: 'error' | 'warning';
  code?: string;
  requestId?: string | null;
}

function classifyLoginError(err: unknown, mode: 'password' | 'apikey'): LoginErrorState {
  if (err instanceof ApiError) {
    if (err.status === 423) {
      return {
        title: 'Account temporarily locked',
        message:
          'Too many failed sign-in attempts temporarily locked this account. Wait before retrying or contact your tenant administrator.',
        tone: 'warning',
        code: err.code,
        requestId: err.requestId,
      };
    }
    if (err.status === 429) {
      return {
        title: 'Too many attempts',
        message: 'Sign-in rate limit reached. Wait a moment before trying again.',
        tone: 'warning',
        code: err.code,
        requestId: err.requestId,
      };
    }
    if (err.status === 401) {
      return {
        title: mode === 'password' ? 'Sign-in failed' : 'API key rejected',
        message:
          mode === 'password'
            ? 'Invalid credentials. Verify your email address, password, tenant slug, and authenticator code.'
            : 'The API key is invalid, expired, or revoked for this tenant.',
        tone: 'error',
        code: err.code,
        requestId: err.requestId,
      };
    }
    return {
      title: 'Authentication error',
      message: err.message,
      tone: 'error',
      code: err.code,
      requestId: err.requestId,
    };
  }
  return {
    title: 'Authentication unavailable',
    message: err instanceof Error ? err.message : 'Unable to reach the authentication service.',
    tone: 'error',
  };
}

export default function LoginPage() {
  const router = useRouter();
  const { isAuthenticated, demoModeDetected, loginWithPassword, loginWithApiKey, refreshPrincipal } =
    useAuth();

  const [mode, setMode] = useState<'password' | 'apikey'>('password');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [tenantSlug, setTenantSlug] = useState('default');
  const [totpCode, setTotpCode] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorState, setErrorState] = useState<LoginErrorState | null>(null);
  const errorRegionId = useId();

  useEffect(() => {
    const code = typeof router.query.code === 'string' ? router.query.code : '';
    const state = typeof router.query.state === 'string' ? router.query.state : '';
    if (!code || !state) return;

    let cancelled = false;
    Promise.resolve()
      .then(() => {
        if (!cancelled) {
          setSubmitting(true);
          setErrorState(null);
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
          setErrorState(classifyLoginError(err, 'password'));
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
      const next = sanitizeNextPath(router.query.next);
      void router.replace(next);
    }
  }, [isAuthenticated, router]);

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setErrorState(null);

    try {
      await loginWithPassword({
        email: email.trim(),
        password,
        tenant_slug: tenantSlug.trim() || 'default',
        totp_code: totpCode.trim() ? totpCode.trim() : null,
      });
      const next = sanitizeNextPath(router.query.next);
      await router.push(next);
    } catch (err) {
      setErrorState(classifyLoginError(err, 'password'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleApiKeySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setErrorState(null);

    try {
      await loginWithApiKey(apiKey);
      const next = sanitizeNextPath(router.query.next);
      await router.push(next);
    } catch (err) {
      setErrorState(classifyLoginError(err, 'apikey'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleOidcLaunch = async () => {
    setSubmitting(true);
    setErrorState(null);
    try {
      const res = await api.auth.oidcLogin(tenantSlug.trim() || 'default');
      window.location.assign(res.authorization_url);
    } catch (err) {
      setErrorState(classifyLoginError(err, 'password'));
      setSubmitting(false);
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      e.preventDefault();
      setMode((prev) => (prev === 'password' ? 'apikey' : 'password'));
      setErrorState(null);
    }
  };

  const inputClass =
    'w-full min-h-[44px] rounded-lg border border-line-control bg-surface-inset px-3 py-2 text-sm text-ink-primary placeholder:text-ink-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring focus-visible:border-accent transition-colors';

  return (
    <div className="min-h-screen bg-surface text-ink-primary flex flex-col">
      <Head>
        <title>Sign In — SENTINEL</title>
      </Head>

      <header className="w-full px-4 sm:px-6 h-12 flex items-center justify-between border-b border-line-subtle bg-surface-raised">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-md bg-accent-fill flex items-center justify-center text-accent-fill-fg">
            <ShieldCheck className="w-4 h-4" aria-hidden="true" />
          </div>
          <div>
            <span className="text-sm font-semibold tracking-tight text-ink-primary">Sentinel</span>
            <span className="ml-2 text-xs text-ink-muted hidden sm:inline">Email investigation</span>
          </div>
        </div>
        <ThemeSwitch />
      </header>

      <main id="main-content" className="flex-1 flex items-center justify-center p-4 sm:p-6">
        <div className="w-full max-w-md space-y-4">
          {demoModeDetected && (
            <Banner tone="warning" title="Demo mode active">
              The API reported unauthenticated demo mode for local evaluation. Sign in to bind a scoped tenant session.
            </Banner>
          )}

          <Card>
            <Card.Body className="p-6 sm:p-8 space-y-6">
              <div className="space-y-1">
                <h1 className="text-xl font-semibold text-ink-primary tracking-tight">
                  Sign in to SENTINEL
                </h1>
                <p className="text-sm text-ink-secondary">
                  Access your tenant email investigation workspace.
                </p>
              </div>

              <div
                role="tablist"
                aria-label="Authentication method"
                className="grid grid-cols-2 rounded-lg border border-line-subtle bg-surface-inset p-1 gap-1"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'password'}
                  onClick={() => {
                    setMode('password');
                    setErrorState(null);
                  }}
                  onKeyDown={handleTabKeyDown}
                  className={cn(
                    'flex items-center justify-center gap-1.5 min-h-[38px] rounded-md text-xs font-medium transition-colors',
                    mode === 'password'
                      ? 'bg-surface-raised text-ink-primary border border-line-default shadow-subtle'
                      : 'text-ink-secondary hover:text-ink-primary border border-transparent',
                  )}
                >
                  <Lock className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Account / SSO</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'apikey'}
                  onClick={() => {
                    setMode('apikey');
                    setErrorState(null);
                  }}
                  onKeyDown={handleTabKeyDown}
                  className={cn(
                    'flex items-center justify-center gap-1.5 min-h-[38px] rounded-md text-xs font-medium transition-colors',
                    mode === 'apikey'
                      ? 'bg-surface-raised text-ink-primary border border-line-default shadow-subtle'
                      : 'text-ink-secondary hover:text-ink-primary border border-transparent',
                  )}
                >
                  <Key className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>API Key</span>
                </button>
              </div>

              {errorState && (
                <div id={errorRegionId}>
                  <Banner tone={errorState.tone} title={errorState.title}>
                    <p>{errorState.message}</p>
                    {(errorState.code || errorState.requestId) && (
                      <p className="mt-1 font-mono text-xs opacity-90">
                        {errorState.code ? `Code: ${errorState.code}` : ''}
                        {errorState.code && errorState.requestId ? ' · ' : ''}
                        {errorState.requestId ? `Request ID: ${errorState.requestId}` : ''}
                      </p>
                    )}
                  </Banner>
                </div>
              )}

              {mode === 'password' ? (
                <form
                  onSubmit={handlePasswordSubmit}
                  className="space-y-4"
                  aria-describedby={errorState ? errorRegionId : undefined}
                >
                  <div>
                    <label htmlFor="login-tenant" className="block text-xs font-medium text-ink-secondary mb-1.5">
                      Tenant Slug
                    </label>
                    <input
                      id="login-tenant"
                      type="text"
                      value={tenantSlug}
                      onChange={(e) => setTenantSlug(e.target.value)}
                      required
                      className={inputClass}
                      placeholder="default"
                    />
                  </div>

                  <div>
                    <label htmlFor="login-email" className="block text-xs font-medium text-ink-secondary mb-1.5">
                      Email Address
                    </label>
                    <input
                      id="login-email"
                      type="email"
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                      className={inputClass}
                      placeholder="analyst@example.org"
                    />
                  </div>

                  <div>
                    <label htmlFor="login-password" className="block text-xs font-medium text-ink-secondary mb-1.5">
                      Password
                    </label>
                    <input
                      id="login-password"
                      type="password"
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      className={inputClass}
                    />
                  </div>

                  <div>
                    <label htmlFor="login-totp" className="block text-xs font-medium text-ink-secondary mb-1.5">
                      Authenticator Code (if enrolled)
                    </label>
                    <input
                      id="login-totp"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      className={cn(inputClass, 'font-mono')}
                      placeholder="123456"
                    />
                  </div>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full min-h-[44px] flex items-center justify-center gap-2 rounded-lg bg-accent-fill text-accent-fill-fg font-semibold text-sm hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
                  >
                    <LogIn className="w-4 h-4" aria-hidden="true" />
                    <span>{submitting ? 'Signing in…' : 'Sign In'}</span>
                  </button>

                  <div className="pt-3 border-t border-line-subtle">
                    <button
                      type="button"
                      onClick={handleOidcLaunch}
                      disabled={submitting}
                      className="w-full min-h-[40px] rounded-lg border border-line-control bg-surface-elevated hover:bg-surface-raised text-sm font-medium text-ink-primary transition-colors disabled:opacity-50"
                    >
                      Continue with OIDC SSO
                    </button>
                  </div>
                </form>
              ) : (
                <form
                  onSubmit={handleApiKeySubmit}
                  className="space-y-4"
                  aria-describedby={errorState ? errorRegionId : undefined}
                >
                  <div>
                    <label htmlFor="login-apikey" className="block text-xs font-medium text-ink-secondary mb-1.5">
                      Tenant API Key
                    </label>
                    <input
                      id="login-apikey"
                      type="password"
                      value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)}
                      required
                      className={cn(inputClass, 'font-mono')}
                      placeholder="snt_..."
                    />
                    <p className="mt-1.5 text-xs text-ink-muted">
                      Stored in tab sessionStorage only and cleared on sign out.
                    </p>
                  </div>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full min-h-[44px] flex items-center justify-center gap-2 rounded-lg bg-accent-fill text-accent-fill-fg font-semibold text-sm hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
                  >
                    <Key className="w-4 h-4" aria-hidden="true" />
                    <span>{submitting ? 'Verifying…' : 'Authenticate with API Key'}</span>
                  </button>
                </form>
              )}
            </Card.Body>
          </Card>

          <p className="text-center text-xs text-ink-muted">
            Session cookies stay HttpOnly · Emails are analyzed read-only
          </p>
        </div>
      </main>
    </div>
  );
}
