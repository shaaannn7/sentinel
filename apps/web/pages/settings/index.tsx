import React, { useRef, useState } from 'react';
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
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { Chip } from '../../src/components/ui/Chip';
import { CopyButton } from '../../src/components/ui/CopyButton';
import { KeyValueList } from '../../src/components/ui/KeyValueList';
import { Page } from '../../src/components/ui/Page';
import { cn } from '../../src/components/ui/cn';
import { api, ApiError, getStoredApiKey, setStoredApiKey } from '../../src/lib/api/client';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { useBrainStatus } from '../../src/lib/hooks/useBrain';
import { useHealth } from '../../src/lib/hooks/useInvestigation';

type SettingsTabId = 'general' | 'security' | 'diagnostics';

const TABS: Array<{ id: SettingsTabId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'general', label: 'Session & API Key', icon: Sliders },
  { id: 'security', label: 'MFA & Mail Intake', icon: Shield },
  { id: 'diagnostics', label: 'System Diagnostics', icon: Activity },
];

export default function SettingsPage() {
  const { principal, hasPermission, refreshPrincipal } = useAuth();
  const canReadBrain = hasPermission('brain:read');
  const canAccessAdmin =
    hasPermission('tenant:settings') ||
    hasPermission('users:manage') ||
    hasPermission('keys:manage') ||
    hasPermission('audit:read');

  const { data: health, isLoading: healthLoading, refetch: refetchHealth } = useHealth();
  const { data: brainStatus } = useBrainStatus({ enabled: canReadBrain });

  const [activeTab, setActiveTab] = useState<SettingsTabId>('general');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [apiKey, setApiKey] = useState(() => getStoredApiKey());
  const [savedKeySuccess, setSavedKeySuccess] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [totpSecret, setTotpSecret] = useState<string | null>(null);
  const [totpUri, setTotpUri] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpMessage, setTotpMessage] = useState<string | null>(null);

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = TABS.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      setActiveTab(TABS[nextIdx].id);
      tabRefs.current[nextIdx]?.focus();
    }
  };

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
      setAuthError(
        err instanceof ApiError ? `${err.message} (${err.code})` : 'TOTP enrollment failed',
      );
    }
  };

  const handleVerifyTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      const res = await api.auth.verifyTotp({ code: totpCode.trim() });
      setTotpMessage(
        res.totp_enabled ? 'TOTP MFA is now enabled on your account.' : 'Verification pending.',
      );
      setTotpCode('');
      setTotpSecret(null);
    } catch (err) {
      setAuthError(
        err instanceof ApiError ? `${err.message} (${err.code})` : 'TOTP verification failed',
      );
    }
  };

  return (
    <AppShell routeLabel="Settings">
      <Head>
        <title>Workspace Settings — SENTINEL</title>
      </Head>

      <Page.Frame width="narrow">
        <Page.Header
          title="Workspace & Personal Security"
          description="Manage active session credentials, TOTP multi-factor authentication, and live service readiness diagnostics."
        />

        <div
          role="tablist"
          aria-label="Settings sections"
          className="flex border-b border-line-subtle gap-1 overflow-x-auto"
        >
          {TABS.map((tab, idx) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                id={`settings-tab-${tab.id}`}
                role="tab"
                type="button"
                aria-selected={selected}
                aria-controls={`settings-panel-${tab.id}`}
                tabIndex={selected ? 0 : -1}
                onClick={() => setActiveTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
                className={cn(
                  'inline-flex items-center gap-2 px-3.5 min-h-[42px] text-xs sm:text-sm font-medium border-b-2 whitespace-nowrap rounded-t-md transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring',
                  selected
                    ? 'border-accent text-accent bg-surface-raised'
                    : 'border-transparent text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated/60',
                )}
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {authError && (
          <Banner tone="error" title="Authentication settings error">
            {authError}
          </Banner>
        )}

        <Page.Body>
          <div
            key={activeTab}
            role="tabpanel"
            id={`settings-panel-${activeTab}`}
            aria-labelledby={`settings-tab-${activeTab}`}
            className="sentinel-tab-panel"
          >
            {activeTab === 'general' && (
              <Card>
                <Card.Header>
                  <h2 className="text-base font-semibold text-ink-primary flex items-center gap-2">
                    <Key className="w-4 h-4 text-accent" aria-hidden="true" />
                    <span>API Key Session Fallback</span>
                  </h2>
                </Card.Header>
                <Card.Body className="p-4 sm:p-5 space-y-4">
                  <p className="text-xs text-ink-secondary leading-relaxed">
                    Recommended authentication uses HttpOnly session cookies via{' '}
                    <Link href="/login" className="text-accent underline">
                      /login
                    </Link>
                    . For service-account or fallback testing, an analyst/admin API key can be kept in tab{' '}
                    <code className="font-mono">sessionStorage</code>.
                  </p>

                  <form onSubmit={handleSaveApiKey} className="space-y-3 max-w-md">
                    <div>
                      <label
                        htmlFor="api-key-input"
                        className="block text-xs font-medium text-ink-muted mb-1"
                      >
                        X-API-Key Header Value
                      </label>
                      <input
                        id="api-key-input"
                        type="password"
                        value={apiKey}
                        onChange={(e) => setApiKey(e.target.value)}
                        placeholder="snt_..."
                        className="w-full min-h-[38px] px-3 py-1.5 text-xs font-mono rounded-md bg-surface-inset border border-line-control text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        type="submit"
                        className="min-h-[36px] px-3.5 py-1.5 text-xs font-semibold rounded-md bg-accent-fill text-accent-fill-fg hover:bg-accent-fill-hover transition-colors"
                      >
                        Save Session Key
                      </button>
                      {savedKeySuccess && (
                        <span className="text-xs text-status-success-fg inline-flex items-center gap-1 font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Verified for {principal?.tenant_id}</span>
                        </span>
                      )}
                    </div>
                  </form>
                </Card.Body>
              </Card>
            )}

            {activeTab === 'security' && (
              <div className="space-y-5">
                <Card>
                  <Card.Header>
                    <h2 className="text-base font-semibold text-ink-primary flex items-center gap-2">
                      <Lock className="w-4 h-4 text-accent" aria-hidden="true" />
                      <span>TOTP Multi-Factor Authentication</span>
                    </h2>
                  </Card.Header>
                  <Card.Body className="p-4 sm:p-5 space-y-4">
                    <p className="text-xs text-ink-secondary leading-relaxed">
                      Enrolling TOTP adds an authenticator-app check on local password sign-in for user accounts.
                    </p>

                    <button
                      type="button"
                      onClick={() => void handleEnrollTotp()}
                      className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-ink-primary text-xs font-semibold hover:bg-surface-raised transition-colors"
                    >
                      Generate New TOTP Secret
                    </button>

                    {totpSecret && (
                      <form
                        onSubmit={handleVerifyTotp}
                        className="p-4 rounded-lg border border-line-subtle bg-surface-inset space-y-3 text-xs font-mono"
                      >
                        <div className="space-y-1">
                          <span className="text-ink-muted block">Secret Key:</span>
                          <div className="flex flex-wrap items-center gap-2">
                            <code className="text-accent break-all">{totpSecret}</code>
                            <CopyButton value={totpSecret} label="Copy secret" />
                          </div>
                        </div>
                        {totpUri && (
                          <div className="space-y-1">
                            <span className="text-ink-muted block">Provisioning URI:</span>
                            <code className="text-ink-secondary break-all block">{totpUri}</code>
                          </div>
                        )}
                        <div className="flex flex-wrap items-center gap-2 pt-2">
                          <input
                            type="text"
                            inputMode="numeric"
                            aria-label="6-digit verification code"
                            value={totpCode}
                            onChange={(e) => setTotpCode(e.target.value)}
                            placeholder="6-digit code"
                            className="min-h-[36px] rounded-md border border-line-control bg-surface-raised px-3 py-1.5 text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
                            required
                          />
                          <button
                            type="submit"
                            className="min-h-[36px] px-3.5 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg font-semibold text-xs hover:bg-accent-fill-hover transition-colors"
                          >
                            Verify &amp; Enable
                          </button>
                        </div>
                      </form>
                    )}

                    {totpMessage && (
                      <Banner tone="success" title="MFA status">
                        {totpMessage}
                      </Banner>
                    )}
                  </Card.Body>
                </Card>

                <Card>
                  <Card.Header>
                    <h2 className="text-base font-semibold text-ink-primary flex items-center gap-2">
                      <Mail className="w-4 h-4 text-accent" aria-hidden="true" />
                      <span>Mail Ingestion &amp; Organization Policies</span>
                    </h2>
                  </Card.Header>
                  <Card.Body className="p-4 sm:p-5 space-y-3">
                    <p className="text-xs text-ink-secondary leading-relaxed">
                      Tenant connectors (Microsoft 365, Google Workspace, IMAP, Report Phishing), retention schedules, and third-party AI opt-in controls are governed in the Admin Console.
                    </p>
                    {canAccessAdmin ? (
                      <Link
                        href="/admin"
                        className="inline-flex items-center gap-1.5 min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-accent text-xs font-semibold hover:bg-surface-raised transition-colors"
                      >
                        Open Admin Console →
                      </Link>
                    ) : (
                      <Chip label="Admin role required for tenant configuration" tone="neutral" />
                    )}
                  </Card.Body>
                </Card>
              </div>
            )}

            {activeTab === 'diagnostics' && (
              <Card>
                <Card.Header className="flex flex-wrap items-center justify-between gap-3">
                  <h2 className="text-base font-semibold text-ink-primary flex items-center gap-2">
                    <Activity className="w-4 h-4 text-accent" aria-hidden="true" />
                    <span>Live Readiness &amp; Subsystems</span>
                  </h2>
                  <button
                    type="button"
                    onClick={() => void refetchHealth()}
                    className="inline-flex items-center gap-1.5 min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-xs text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
                  >
                    <RefreshCw
                      className={`w-3.5 h-3.5 ${healthLoading ? 'motion-safe:animate-spin text-accent' : ''}`}
                      aria-hidden="true"
                    />
                    <span>Check readiness</span>
                  </button>
                </Card.Header>

                <Card.Body className="p-4 sm:p-5">
                  <KeyValueList columns={3}>
                    <KeyValueList.Item label="Readiness (/ready)">
                      <Chip
                        label={
                          health?.ready
                            ? 'Ready'
                            : healthLoading
                              ? 'Checking…'
                              : 'Unavailable'
                        }
                        tone={health?.ready ? 'pass' : 'warning'}
                      />
                    </KeyValueList.Item>
                    <KeyValueList.Item label="Brain Classifier">
                      <span className="inline-flex items-center gap-1.5 font-mono text-xs text-ink-primary">
                        <Cpu className="w-3.5 h-3.5 text-accent" aria-hidden="true" />
                        <span>
                          {!canReadBrain
                            ? 'Restricted (brain:read)'
                            : brainStatus?.version
                              ? `v${brainStatus.version}`
                              : 'Unavailable'}
                        </span>
                      </span>
                    </KeyValueList.Item>
                    <KeyValueList.Item label="Active Tenant Role" mono>
                      {(principal?.role || 'Unauthenticated').toUpperCase()}
                    </KeyValueList.Item>
                  </KeyValueList>
                </Card.Body>
              </Card>
            )}
          </div>
        </Page.Body>
      </Page.Frame>
    </AppShell>
  );
}
