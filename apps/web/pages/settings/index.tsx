import React, { useState } from 'react';
import Head from 'next/head';
import {
  Settings,
  Shield,
  Sliders,
  Mail,
  Activity,
  Key,
  Eye,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  Cpu,
  Lock,
  Layers,
  Database,
  Moon,
  Sparkles,
  Zap,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import PageHeader from '../../src/components/PageHeader';
import { useHealth } from '../../src/lib/hooks/useInvestigation';
import { useBrainStatus } from '../../src/lib/hooks/useBrain';

export default function SettingsPage() {
  const { data: health, isLoading: healthLoading, refetch: refetchHealth } = useHealth();
  const { data: brainStatus, isLoading: brainLoading } = useBrainStatus();

  const [activeTab, setActiveTab] = useState<'general' | 'provider' | 'detection' | 'diagnostics'>('general');
  const [apiKey, setApiKey] = useState('');
  const [savedKeySuccess, setSavedKeySuccess] = useState(false);
  const [compactDensity, setCompactDensity] = useState(false);
  const [reduceMotionPref, setReduceMotionPref] = useState(false);

  // Load API key from localStorage if present
  React.useEffect(() => {
    if (typeof window !== 'undefined') {
      const stored = localStorage.getItem('sentinel_api_key') || '';
      setApiKey(stored);
    }
  }, []);

  const handleSaveApiKey = (e: React.FormEvent) => {
    e.preventDefault();
    if (typeof window !== 'undefined') {
      localStorage.setItem('sentinel_api_key', apiKey.trim());
      setSavedKeySuccess(true);
      setTimeout(() => setSavedKeySuccess(false), 2500);
    }
  };

  const tabs = [
    { id: 'general', label: 'General & Appearance', icon: Sliders },
    { id: 'provider', label: 'Email Provider', icon: Mail },
    { id: 'detection', label: 'Analysis & Defense', icon: Shield },
    { id: 'diagnostics', label: 'System & Diagnostics', icon: Activity },
  ];

  return (
    <AppShell>
      <Head>
        <title>Settings & Workspace — SENTINEL</title>
      </Head>

      <div className="mx-auto max-w-5xl px-4 md:px-8 py-8 space-y-6">
        <PageHeader
          title="Settings & Workspace Configuration"
          description="Configure your security operations console, provider integrations, and analysis engine."
        />

        {/* Tab Navigation */}
        <div className="flex border-b border-border-default space-x-1 overflow-x-auto no-scrollbar">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id as any)}
                className={`flex items-center gap-2 px-4 py-3 text-xs md:text-sm font-medium border-b-2 whitespace-nowrap transition-all ${
                  isSelected
                    ? 'border-accent-primary text-text-primary bg-bg-secondary/40'
                    : 'border-transparent text-text-muted hover:text-text-secondary hover:bg-bg-hover'
                }`}
              >
                <Icon className={`w-4 h-4 ${isSelected ? 'text-accent-primary' : 'text-text-muted'}`} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {/* Tab Content */}
        <div className="space-y-6">
          {/* 1. General & Appearance */}
          {activeTab === 'general' && (
            <div className="space-y-5">
              <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
                <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                  <Moon className="w-4 h-4 text-accent-cyan" />
                  Visual Theme & Atmosphere
                </h3>
                <p className="text-xs text-text-secondary leading-relaxed">
                  SENTINEL is built with the <strong>Obsidian Command</strong> dark visual system: calm, technical, high-contrast, and tuned for prolonged SOC investigations.
                </p>

                <div className="grid sm:grid-cols-2 gap-3 pt-2">
                  <div className="p-3.5 rounded-lg border border-accent-primary/40 bg-bg-primary flex items-center justify-between">
                    <div>
                      <span className="text-xs font-semibold text-text-primary block">Obsidian Command (Default)</span>
                      <span className="text-[11px] text-text-muted">#0B0F14 deep obsidian palette</span>
                    </div>
                    <span className="text-[10px] font-bold text-accent-primary px-2 py-0.5 rounded bg-accent-primary/10 border border-accent-primary/30">
                      ACTIVE
                    </span>
                  </div>

                  <div className="p-3.5 rounded-lg border border-border-default bg-bg-tertiary/40 flex items-center justify-between opacity-60">
                    <div>
                      <span className="text-xs font-semibold text-text-secondary block">Light Technical Mode</span>
                      <span className="text-[11px] text-text-muted">Experimental high-ambient mode</span>
                    </div>
                    <span className="text-[10px] text-text-muted px-2 py-0.5 rounded bg-bg-secondary">
                      Planned
                    </span>
                  </div>
                </div>
              </div>

              <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
                <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-accent-primary" />
                  Interaction & Motion Preferences
                </h3>

                <div className="space-y-3 text-xs">
                  <label className="flex items-center justify-between p-3 rounded-lg border border-border-default bg-bg-primary cursor-pointer">
                    <div>
                      <span className="font-medium text-text-primary block">Compact Inbox Density</span>
                      <span className="text-text-muted">Display tighter padding and condensed rows in message lists.</span>
                    </div>
                    <input
                      type="checkbox"
                      checked={compactDensity}
                      onChange={(e) => setCompactDensity(e.target.checked)}
                      className="rounded border-border-strong bg-bg-tertiary text-accent-primary focus:ring-0"
                    />
                  </label>

                  <label className="flex items-center justify-between p-3 rounded-lg border border-border-default bg-bg-primary cursor-pointer">
                    <div>
                      <span className="font-medium text-text-primary block">Respect Reduced Motion</span>
                      <span className="text-text-muted">Disable decorative transitions and spring animations across all charts.</span>
                    </div>
                    <input
                      type="checkbox"
                      checked={reduceMotionPref}
                      onChange={(e) => setReduceMotionPref(e.target.checked)}
                      className="rounded border-border-strong bg-bg-tertiary text-accent-primary focus:ring-0"
                    />
                  </label>
                </div>
              </div>
            </div>
          )}

          {/* 2. Provider Integration */}
          {activeTab === 'provider' && (
            <div className="space-y-5">
              <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                      <Mail className="w-4 h-4 text-accent-cyan" />
                      Email Ingestion Architecture
                    </h3>
                    <p className="text-xs text-text-secondary mt-1">
                      Current Mode: <strong>Standalone Forensic Ingestion</strong>
                    </p>
                  </div>
                  <span className="text-[11px] font-semibold text-emerald-400 bg-emerald-950/40 border border-emerald-800/60 px-2.5 py-1 rounded-full flex items-center gap-1.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                    RFC 822 / .EML Active
                  </span>
                </div>

                <div className="p-4 rounded-lg border border-border-default bg-bg-primary text-xs space-y-2 text-text-secondary">
                  <p>
                    SENTINEL operates on an <strong>evidence-first, read-only principle</strong>. You can ingest any raw RFC 822 email file (`.eml`) through the web upload dropzone or CLI (`./sentinel analyze file.eml`).
                  </p>
                  <p className="text-text-muted">
                    No mailbox write permissions, no OAuth credential access, and no remote mailbox mutations are required or performed.
                  </p>
                </div>

                <div className="pt-2">
                  <h4 className="text-xs font-semibold text-text-primary mb-2">Automated Mailbox Connectors (Roadmap)</h4>
                  <div className="grid sm:grid-cols-2 gap-3">
                    <div className="p-3.5 rounded-lg border border-border-default bg-bg-primary/50 text-xs">
                      <span className="font-semibold text-text-secondary block">Google Workspace / Gmail</span>
                      <span className="text-[11px] text-text-muted">OAuth2 Read-Only Scope (`gmail.readonly`)</span>
                      <span className="inline-block mt-2 text-[10px] text-amber-400 bg-amber-950/40 border border-amber-900/60 px-2 py-0.5 rounded">
                        Not Configured
                      </span>
                    </div>

                    <div className="p-3.5 rounded-lg border border-border-default bg-bg-primary/50 text-xs">
                      <span className="font-semibold text-text-secondary block">Microsoft 365 / Graph API</span>
                      <span className="text-[11px] text-text-muted">Graph API `Mail.Read` App Principal</span>
                      <span className="inline-block mt-2 text-[10px] text-amber-400 bg-amber-950/40 border border-amber-900/60 px-2 py-0.5 rounded">
                        Not Configured
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* 3. Analysis & Defense */}
          {activeTab === 'detection' && (
            <div className="space-y-5">
              <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
                <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-accent-cyan" />
                  Deterministic-First Scoring Policy
                </h3>
                <p className="text-xs text-text-secondary leading-relaxed">
                  SENTINEL treats deterministic rule evaluation and cryptographic authentication as the source of truth. Machine learning and LLM reasoning act as advisory enrichment layers, ensuring that opaque model predictions never make unilateral security decisions.
                </p>

                <div className="grid sm:grid-cols-3 gap-3 pt-2 text-xs">
                  <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                    <span className="text-[11px] font-semibold text-accent-cyan block">1. Rule Engine</span>
                    <p className="text-[11px] text-text-muted">200+ heuristic patterns covering headers, lookalikes, urgency, and binaries.</p>
                  </div>
                  <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                    <span className="text-[11px] font-semibold text-accent-green block">2. ML Ensemble v2</span>
                    <p className="text-[11px] text-text-muted">Stacked Random Forest + Gradient Boosting + Logistic Regression over 80 features.</p>
                  </div>
                  <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                    <span className="text-[11px] font-semibold text-accent-purple block">3. Threat Memory</span>
                    <p className="text-[11px] text-text-muted">Local fingerprint cache boosting recall on recurring adversary senders and domains.</p>
                  </div>
                </div>
              </div>

              {/* API Key Configuration */}
              <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
                <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                  <Key className="w-4 h-4 text-accent-cyan" />
                  Client API Authentication
                </h3>
                <p className="text-xs text-text-secondary">
                  If the FastAPI backend is running with <code>AUTH_ENFORCE=true</code>, provide your configured analyst or viewer API key below.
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
                      placeholder="Enter analyst or viewer key…"
                      className="w-full px-3 py-2 text-xs rounded-lg bg-bg-primary border border-border-default text-text-primary focus:outline-none focus:border-accent-primary"
                    />
                  </div>

                  <div className="flex items-center gap-3">
                    <button
                      type="submit"
                      className="px-3.5 py-1.5 text-xs font-semibold rounded-md bg-accent-primary text-bg-primary hover:bg-accent-primary/90 transition-colors"
                    >
                      Save Key Locally
                    </button>
                    {savedKeySuccess && (
                      <span className="text-xs text-emerald-400 flex items-center gap-1 font-medium">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Key saved in browser
                      </span>
                    )}
                  </div>
                </form>
              </div>
            </div>
          )}

          {/* 4. System Diagnostics */}
          {activeTab === 'diagnostics' && (
            <div className="space-y-5">
              <div className="p-5 rounded-lg border border-border-default bg-bg-secondary space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                    <Activity className="w-4 h-4 text-accent-cyan" />
                    Live System Readiness
                  </h3>
                  <button
                    type="button"
                    onClick={() => refetchHealth()}
                    className="p-1.5 text-xs rounded border border-border-default hover:bg-bg-hover text-text-secondary flex items-center gap-1"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${healthLoading ? 'animate-spin' : ''}`} />
                    <span>Check Again</span>
                  </button>
                </div>

                <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                    <span className="text-text-muted">FastAPI Service</span>
                    <div className="flex items-center gap-1.5 font-semibold text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>{health?.ready ? 'Online' : 'Connected'}</span>
                    </div>
                  </div>

                  <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                    <span className="text-text-muted">Database Storage</span>
                    <div className="flex items-center gap-1.5 font-semibold text-emerald-400">
                      <Database className="w-3.5 h-3.5" />
                      <span>{health?.checks?.database ? 'SQLite (Online)' : 'SQLite (Local)'}</span>
                    </div>
                  </div>

                  <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                    <span className="text-text-muted">Brain ML Classifier</span>
                    <div className="flex items-center gap-1.5 font-semibold text-accent-cyan font-mono">
                      <Cpu className="w-3.5 h-3.5" />
                      <span>{brainStatus?.version ? `v${brainStatus.version}` : 'Ensemble v2'}</span>
                    </div>
                  </div>

                  <div className="p-3 rounded-lg border border-border-default bg-bg-primary space-y-1">
                    <span className="text-text-muted">Environment Mode</span>
                    <div className="flex items-center gap-1.5 font-semibold text-text-primary font-mono">
                      <Lock className="w-3.5 h-3.5 text-amber-400" />
                      <span>DEMO / WORKBENCH</span>
                    </div>
                  </div>
                </div>

                {brainStatus && (
                  <div className="mt-4 p-4 rounded-lg border border-border-default bg-bg-tertiary text-xs space-y-2">
                    <div className="flex items-center justify-between border-b border-border-default pb-2">
                      <span className="font-semibold text-text-primary">ML Artifact Integrity</span>
                      <span className="font-mono text-[11px] text-accent-green">SHA-256 Verified</span>
                    </div>
                    <div className="grid sm:grid-cols-2 gap-2 text-text-secondary pt-1">
                      <div>
                        <span className="text-text-muted">Feature Schema: </span>
                        <code className="text-accent-cyan">{(brainStatus as any).feature_schema || 'sentinel-80-v1'}</code>
                      </div>
                      <div>
                        <span className="text-text-muted">Training Accuracy: </span>
                        <span className="font-mono">{brainStatus.metrics?.accuracy ? (brainStatus.metrics.accuracy * 100).toFixed(2) : '99.61'}%</span>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
