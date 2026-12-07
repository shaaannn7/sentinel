import React, { useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import {
  Activity,
  CheckCircle2,
  Cpu,
  Key,
  Lock,
  Mail,
  RefreshCw,
  Shield,
  Sliders,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import PageHeader from '../../src/components/PageHeader';
import { api, ApiError, getStoredApiKey, setStoredApiKey } from '../../src/lib/api/client';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { useHealth } from '../../src/lib/hooks/useInvestigation';
import { useBrainStatus } from '../../src/lib/hooks/useBrain';

export default function SettingsPage() {
  const { principal, refreshPrincipal } = useAuth();
  const { data: health, isLoading: healthLoading, refetch: refetchHealth } = useHealth();
  const { data: brainStatus } = useBrainStatus();

  const [activeTab, setActiveTab] = useState<'general' | 'security' | 'diagnostics'>('general');
  const [apiKey, setApiKey] = useState(() => getStoredApiKey());
  const [savedKeySuccess, setSavedKeySuccess] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpUri, setTotpUri] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpMessage, setTotpMessage] = useState<string | null>(null);

  const handleSaveApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setSavedKeySuccess(false);
    setStoredApiKey(apiKey);
    const me = await refreshPrincipal();
    if (me) {
      setSavedKeySuccess(true);
    } else {
      setAuthError('Key stored locally, but principal verification failed or returned 401.');
    }
  };

  const handleEnrollTotp = async () => {
    setAuthError(null);
    setTotpMessage(null);
    try {
      const res = await api.auth.enrollTotp();
      setTotpSecret(res.secret);
      setTotpUri(res.otpauth_uri);
    } catch (err) {
      setAuthError(err instanceof ApiError ? `${err.message} (${err.code})` : 'TOTP enrollment failed');
    }
  };

  const handleVerifyTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      const res = await api.auth.verifyTotp({ code: totpCode.trim() });
      setTotpMessage(res.totp_enabled ? 'TOTP MFA is now enabled on your account.' : 'Verification pending.');
      setTotpCode('');
      setTotpSecret(null);
    } catch (err) {
      setAuthError(err instanceof ApiError ? `${err.message} (${err.code})` : 'TOTP verification failed');
    }
  };

  const tabs = [
    { id: 'general', label: 'Session & API Key', icon: Sliders },
    { id: 'security', label: 'MFA & Mail Intake', icon: Shield },
    { id: 'diagnostics', label: 'System Diagnostics', icon: Activity },
  ];

  return (
    <AppShell>
      <Head>
        <title>Workspace Settings — SENTINEL</title>
      </Head>

      <div className="mx-auto max-w-5xl px-4 md:px-8 py-8 space-y-6">
        <PageHeader
          title="Workspace & Personal Security"
          description="Manage your active session credentials, TOTP multi-factor authentication, and service readiness."
        />

        <div className="flex border-b border-border-default space-x-1 overflow-x-auto">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id as typeof activeTab)}
                className={`flex items-center gap-2 px-4 py-3 text-xs md:text-sm font-medium border-b-2 whitespace-nowrap transition-all ${
                  isSelected
                    ? 'border-accent-cyan text-accent-cyan bg-bg-secondary/40'
                    : 'border-transparent text-text-muted hover:text-text-secondary hover:bg-bg-hover'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {authError && (
          <div role="alert" className="p-3 rounded-lg border border-accent-red/30 bg-accent-red/10 text-xs text-accent-red">
            {authError}
          </div>
        )}

        {activeTab === 'general' && (
          <div className="space-y-5">
            <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
              <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                <Key className="w-4 h-4 text-accent-cyan" />
                API Key Session Fallback
              </h3>
              <p className="text-xs text-text-secondary">
                Recommended authentication is HttpOnly session cookies via <Link href="/login" className="text-accent-cyan underline">/login</Link>. For service or fallback usage, an analyst/admin API key can be kept in tab <code>sessionStorage</code>.
              </p>

              <form onSubmit={handleSaveApiKey} className="space-y-3 max-w-md">
                <div>
                  <label htmlFor="api-key-input" className="text-xs text-text-muted block mb-1">
                    X-API-Key Header Value
                  </label>
                  <input
                    id="api-key-input"
                    type="password"
                    value={apiKey}
                    onChange={(e) => setApiKey(e.target.value)}
                    placeholder="snt_..."
                    className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-bg-primary border border-border-default text-text-primary focus:outline-none focus:border-accent-cyan"
                  />
                </div>
                <div className="flex items-center gap-3">
                  <button
                    type="submit"
                    className="px-3.5 py-1.5 text-xs font-semibold rounded-md bg-accent-cyan text-bg-primary hover:bg-accent-cyan/90"
                  >
                    Save Session Key
                  </button>
                  {savedKeySuccess && (
                    <span className="text-xs text-accent-green flex items-center gap-1 font-medium">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Verified for {principal?.tenant_id}
                    </span>
                  )}
                </div>
              </form>
            </div>
          </div>
        )}

        {activeTab === 'security' && (
          <div className="space-y-5">
            <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
              <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                <Lock className="w-4 h-4 text-accent-cyan" />
                TOTP Multi-Factor Authentication
              </h3>
              <p className="text-xs text-text-secondary">
                Enrolling TOTP adds an authenticator-app check on local password sign-in. Available for signed-in user accounts.
              </p>

              <button
                type="button"
                onClick={() => void handleEnrollTotp()}
                className="px-3.5 py-2 rounded-lg border border-accent-cyan/30 bg-accent-cyan/10 text-accent-cyan text-xs font-semibold"
              >
                Generate New TOTP Secret
              </button>

              {totpSecret && (
                <form onSubmit={handleVerifyTotp} className="p-4 rounded-lg border border-border-default bg-bg-primary space-y-3 text-xs font-mono">
                  <div>
                    <span className="text-text-muted block">Secret Key:</span>
                    <code className="text-accent-cyan break-all">{totpSecret}</code>
                  </div>
                  {totpUri && (
                    <div>
                      <span className="text-text-muted block">Provisioning URI:</span>
                      <code className="text-text-secondary break-all">{totpUri}</code>
                    </div>
                  )}
                  <div className="flex items-center gap-2 pt-2">
                    <input
                      type="text"
                      inputMode="numeric"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder="6-digit code"
                      className="rounded border border-border-default bg-bg-secondary px-3 py-1.5 text-text-primary"
                      required
                    />
                    <button
                      type="submit"
                      className="px-3 py-1.5 rounded bg-accent-cyan text-bg-primary font-semibold"
                    >
                      Verify &amp; Enable
                    </button>
                  </div>
                </form>
              )}

              {totpMessage && (
                <div role="status" className="text-xs text-accent-green font-mono">
                  {totpMessage}
                </div>
              )}
            </div>

            <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-3">
              <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                <Mail className="w-4 h-4 text-accent-cyan" />
                Mail Ingestion &amp; Organization Policies
              </h3>
              <p className="text-xs text-text-secondary">
                Tenant connectors (Microsoft 365, Google Workspace, IMAP, Report Phishing), retention schedules, and third-party AI opt-in controls are managed in the Admin Console.
              </p>
              <Link
                href="/admin"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-accent-cyan/15 border border-accent-cyan/30 text-accent-cyan text-xs font-semibold"
              >
                Open Admin Console →
              </Link>
            </div>
          </div>
        )}

        {activeTab === 'diagnostics' && (
          <div className="space-y-5">
            <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                  <Activity className="w-4 h-4 text-accent-cyan" />
                  Live Readiness &amp; Subsystems
                </h3>
                <button
                  type="button"
                  onClick={() => void refetchHealth()}
                  className="px-2.5 py-1 text-xs rounded border border-border-default hover:bg-bg-hover text-text-secondary flex items-center gap-1"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${healthLoading ? 'animate-spin' : ''}`} />
                  <span>Check</span>
                </button>
              </div>

              <div className="grid sm:grid-cols-3 gap-3 text-xs font-mono">
                <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                  <span className="text-text-muted">Readiness (/ready)</span>
                  <div className="font-semibold text-accent-green">
                    {health?.ready ? 'Ready' : healthLoading ? 'Checking...' : 'Check Pending'}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                  <span className="text-text-muted">Brain Classifier</span>
                  <div className="flex items-center gap-1.5 font-semibold text-accent-cyan">
                    <Cpu className="w-3.5 h-3.5" />
                    <span>{brainStatus?.version ? `v${brainStatus.version}` : '—'}</span>
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                  <span className="text-text-muted">Active Tenant Role</span>
                  <div className="font-semibold text-text-primary uppercase">
                    {principal?.role || 'Unauthenticated'}
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
