import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import {
  Background,
  Controls,
  Edge,
  MarkerType,
  Node,
  Position,
  ReactFlow,
} from '@xyflow/react';
import {
  AlertTriangle,
  ExternalLink,
  FileText,
  Globe,
  Mail,
  Route,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { defangObservable, defangUrl } from '../lib/utils/security';
import { Chip } from './ui/Chip';
import { DefangedValue } from './ui/DefangedValue';
import { cn } from './ui/cn';

export const MAX_GRAPH_NODES = 60;

type NodeCategory = 'sender' | 'message' | 'auth' | 'indicator' | 'attachment' | 'hop' | 'verdict';

interface GraphMetadata {
  category: NodeCategory;
  title: string;
  subtitle: string;
  severity?: 'safe' | 'warn' | 'threat';
  details: Record<string, string | number | boolean>;
  searchTerm?: string;
}

interface RelationshipRow {
  id: string;
  source: string;
  relationship: string;
  target: string;
  category: NodeCategory;
  severity: 'safe' | 'warn' | 'threat';
}

interface ThreatGraphProps {
  investigation: {
    id: string;
    externalId: string;
    subject: string;
    verdict: string;
    riskScore: number;
    sender: string;
    artifact?: {
      indicators?: Array<{ id: string; type: string; value: string; confidence: number; threatVerdict?: string }>;
      attachments?: Array<{ id: string; filename: string; size: number; isSuspicious: boolean; sha256?: string }>;
      authResults?: Array<{ protocol?: string; rawResult?: string; domain?: string; overall?: string }>;
      receivedHops?: Array<{ index: number; from: string; by: string; ipAddress?: string; timestamp?: string }>;
    };
  };
}

const LEGEND_ITEMS: Array<{ label: string; category: NodeCategory; dotClass: string }> = [
  { label: 'Sender / Host', category: 'sender', dotClass: 'bg-accent' },
  { label: 'Message', category: 'message', dotClass: 'bg-status-info-fg' },
  { label: 'Auth', category: 'auth', dotClass: 'bg-verdict-benign-accent' },
  { label: 'Attachment', category: 'attachment', dotClass: 'bg-verdict-malicious-accent' },
  { label: 'Relay hop', category: 'hop', dotClass: 'bg-status-info-fg' },
  { label: 'Indicator', category: 'indicator', dotClass: 'bg-verdict-suspicious-accent' },
  { label: 'Verdict', category: 'verdict', dotClass: 'bg-verdict-malicious-accent' },
];

export const ThreatRelationshipGraph: React.FC<ThreatGraphProps> = ({ investigation }) => {
  const [filterCategory, setFilterCategory] = useState<'all' | 'auth' | 'indicator' | 'attachment' | 'hop'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [showAllNodes, setShowAllNodes] = useState(false);

  const { nodes, edges, metadataMap, totalEntities, truncatedCount, relationshipRows } = useMemo(() => {
    const rawSender = investigation.sender || 'unknown@sender';
    const defangedSender = defangObservable(rawSender, 'email');
    const rawDomain = rawSender.includes('@') ? rawSender.split('@')[1] : rawSender;
    const defangedDomain = defangObservable(rawDomain, 'domain');

    const indicators = investigation.artifact?.indicators || [];
    const attachments = investigation.artifact?.attachments || [];
    const authResults = investigation.artifact?.authResults || [];
    const hops = investigation.artifact?.receivedHops || [];

    const filteredAuth = filterCategory === 'all' || filterCategory === 'auth' ? authResults : [];
    const filteredInds = filterCategory === 'all' || filterCategory === 'indicator' ? indicators : [];
    const filteredAtts = filterCategory === 'all' || filterCategory === 'attachment' ? attachments : [];
    const filteredHops = filterCategory === 'all' || filterCategory === 'hop' ? hops : [];

    const coreCount = 3;
    const totalCount =
      coreCount + filteredAuth.length + filteredAtts.length + filteredInds.length + filteredHops.length;

    const remainingAfterCore = showAllNodes ? Number.MAX_SAFE_INTEGER : Math.max(0, MAX_GRAPH_NODES - coreCount);
    let budget = remainingAfterCore;

    const takeAuth = filteredAuth.slice(0, showAllNodes ? filteredAuth.length : Math.min(filteredAuth.length, 6));
    budget = showAllNodes ? budget : Math.max(0, budget - takeAuth.length);

    const takeAtts = filteredAtts.slice(0, Math.min(filteredAtts.length, budget));
    budget = showAllNodes ? budget : Math.max(0, budget - takeAtts.length);

    const takeHops = filteredHops.slice(0, showAllNodes ? filteredHops.length : Math.min(filteredHops.length, Math.min(10, budget)));
    budget = showAllNodes ? budget : Math.max(0, budget - takeHops.length);

    const takeInds = filteredInds.slice(0, budget);

    const meta = new Map<string, GraphMetadata>();
    const flowNodes: Node[] = [];
    const flowEdges: Edge[] = [];
    const rows: RelationshipRow[] = [];
    const isHighRisk =
      investigation.riskScore >= 50 || ['malicious', 'phishing'].includes(investigation.verdict.toLowerCase());

    const pushNode = (
      id: string,
      x: number,
      y: number,
      data: GraphMetadata,
      borderColor: string,
      bgColor: string,
    ) => {
      meta.set(id, data);
      flowNodes.push({
        id,
        position: { x, y },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: `${data.category.toUpperCase()}: ${data.title}`,
        },
        style: {
          background: bgColor,
          color: 'var(--text-primary)',
          border: `1.5px solid ${borderColor}`,
          borderRadius: '10px',
          fontSize: '12px',
          fontFamily: 'var(--font-mono)',
          padding: '8px 10px',
          width: 220,
        },
      });
    };

    const centerY = 180;

    pushNode(
      'sender',
      20,
      centerY,
      {
        category: 'sender',
        title: defangedDomain,
        subtitle: defangedSender,
        severity: isHighRisk ? 'threat' : 'safe',
        details: { address: defangedSender, domain: defangedDomain },
        searchTerm: rawDomain,
      },
      isHighRisk ? 'var(--verdict-malicious-border)' : 'var(--accent)',
      'var(--bg-surface-raised)',
    );

    pushNode(
      'message',
      290,
      centerY,
      {
        category: 'message',
        title: investigation.externalId,
        subtitle: investigation.subject || '(No Subject)',
        severity: isHighRisk ? 'threat' : 'safe',
        details: {
          external_id: investigation.externalId,
          subject: investigation.subject || '(No Subject)',
        },
      },
      'var(--status-info-border)',
      'var(--bg-surface-elevated)',
    );

    flowEdges.push({
      id: 'e-sender-msg',
      source: 'sender',
      target: 'message',
      animated: isHighRisk,
      markerEnd: { type: MarkerType.ArrowClosed },
      style: { stroke: 'var(--border-strong)' },
    });
    rows.push({
      id: 'rel-sender-msg',
      source: defangedSender,
      relationship: 'sent',
      target: investigation.externalId,
      category: 'sender',
      severity: isHighRisk ? 'threat' : 'safe',
    });

    const entityItems: Array<{
      id: string;
      data: GraphMetadata;
      border: string;
      bg: string;
      relLabel: string;
    }> = [];

    takeAuth.forEach((auth, idx) => {
      const passed = (auth.rawResult || auth.overall || '').toLowerCase() === 'pass';
      const domainSafe = defangObservable(auth.domain || rawDomain, 'domain');
      entityItems.push({
        id: `auth-${idx}`,
        border: passed ? 'var(--verdict-benign-border)' : 'var(--verdict-malicious-border)',
        bg: passed ? 'rgb(var(--verdict-benign-bg-rgb))' : 'rgb(var(--verdict-malicious-bg-rgb))',
        relLabel: 'checked auth',
        data: {
          category: 'auth',
          title: `${auth.protocol || 'AUTH'} (${auth.rawResult || auth.overall || 'none'})`,
          subtitle: domainSafe,
          severity: passed ? 'safe' : 'threat',
          details: {
            protocol: auth.protocol || 'AUTH',
            result: auth.rawResult || auth.overall || 'none',
            domain: domainSafe,
          },
        },
      });
    });

    takeAtts.forEach((att, idx) => {
      entityItems.push({
        id: `att-${att.id || idx}`,
        border: att.isSuspicious ? 'var(--verdict-malicious-border)' : 'var(--border-default)',
        bg: att.isSuspicious ? 'rgb(var(--verdict-malicious-bg-rgb))' : 'var(--bg-surface-raised)',
        relLabel: 'contains attachment',
        data: {
          category: 'attachment',
          title: att.filename,
          subtitle: `${Math.round(att.size / 1024)} KB`,
          severity: att.isSuspicious ? 'threat' : 'safe',
          details: {
            filename: att.filename,
            size_bytes: att.size,
            suspicious: att.isSuspicious,
            sha256: att.sha256 || 'n/a',
          },
          searchTerm: att.sha256 || att.filename,
        },
      });
    });

    takeHops.forEach((hop, idx) => {
      const fromSafe = defangObservable(hop.from, 'domain');
      const bySafe = defangObservable(hop.by, 'domain');
      const ipSafe = hop.ipAddress ? defangObservable(hop.ipAddress, 'ip') : 'unknown';
      entityItems.push({
        id: `hop-${idx}`,
        border: 'var(--status-info-border)',
        bg: 'var(--bg-surface-raised)',
        relLabel: 'relayed through',
        data: {
          category: 'hop',
          title: `Hop #${hop.index}: ${fromSafe}`,
          subtitle: `by ${bySafe}`,
          severity: 'warn',
          details: {
            hop_number: hop.index,
            from_host: fromSafe,
            by_host: bySafe,
            ip_address: ipSafe,
            timestamp: hop.timestamp || 'unknown',
          },
          searchTerm: hop.ipAddress || hop.from,
        },
      });
    });

    takeInds.forEach((ind, idx) => {
      const displayVal =
        ind.type === 'URL' ? defangUrl(ind.value) : defangObservable(ind.value, ind.type === 'IP' ? 'ip' : ind.type === 'DOMAIN' ? 'domain' : 'auto');
      const isMal = (ind.threatVerdict || '').toLowerCase() === 'malicious';
      entityItems.push({
        id: `ind-${ind.id || idx}`,
        border: isMal ? 'var(--verdict-malicious-border)' : 'var(--verdict-suspicious-border)',
        bg: isMal ? 'rgb(var(--verdict-malicious-bg-rgb))' : 'rgb(var(--verdict-suspicious-bg-rgb))',
        relLabel: 'extracted observable',
        data: {
          category: 'indicator',
          title: `${ind.type}: ${displayVal.slice(0, 26)}`,
          subtitle: displayVal,
          severity: isMal ? 'threat' : 'warn',
          details: {
            type: ind.type,
            value: displayVal,
            verdict: ind.threatVerdict || 'unknown',
            confidence: ind.confidence,
          },
          searchTerm: ind.value,
        },
      });
    });

    const cols = Math.max(1, Math.ceil(entityItems.length / 8));
    entityItems.forEach((item, idx) => {
      const colIdx = Math.floor(idx / 8);
      const rowIdx = idx % 8;
      const x = 570 + colIdx * 250;
      const y = 30 + rowIdx * 78;
      pushNode(item.id, x, y, item.data, item.border, item.bg);
      flowEdges.push({
        id: `e-msg-${item.id}`,
        source: 'message',
        target: item.id,
        style: { stroke: item.border },
      });
      flowEdges.push({
        id: `e-${item.id}-verdict`,
        source: item.id,
        target: 'verdict',
        style: { stroke: 'var(--border-control)' },
      });
      rows.push({
        id: `rel-${item.id}`,
        source: investigation.externalId,
        relationship: item.relLabel,
        target: `${item.data.title}${item.data.subtitle && item.data.subtitle !== item.data.title ? ` (${item.data.subtitle})` : ''}`,
        category: item.data.category,
        severity: item.data.severity || 'warn',
      });
    });

    const verdictX = 570 + cols * 250 + 40;
    pushNode(
      'verdict',
      verdictX,
      centerY,
      {
        category: 'verdict',
        title: `${investigation.verdict.toUpperCase()} (${Math.round(investigation.riskScore)}/100)`,
        subtitle: `Investigation ${investigation.externalId}`,
        severity: isHighRisk ? 'threat' : 'safe',
        details: {
          verdict: investigation.verdict,
          risk_score: investigation.riskScore,
        },
      },
      isHighRisk ? 'var(--verdict-malicious-border)' : 'var(--verdict-benign-border)',
      isHighRisk ? 'rgb(var(--verdict-malicious-bg-rgb))' : 'rgb(var(--verdict-benign-bg-rgb))',
    );

    if (entityItems.length === 0) {
      flowEdges.push({
        id: 'e-msg-verdict',
        source: 'message',
        target: 'verdict',
        markerEnd: { type: MarkerType.ArrowClosed },
        style: { stroke: 'var(--border-strong)' },
      });
    }

    rows.push({
      id: 'rel-msg-verdict',
      source: investigation.externalId,
      relationship: 'evaluated verdict',
      target: `${investigation.verdict.toUpperCase()} (${Math.round(investigation.riskScore)}/100)`,
      category: 'verdict',
      severity: isHighRisk ? 'threat' : 'safe',
    });

    const rendered = flowNodes.length;
    const omitted = Math.max(0, totalCount - rendered);

    return {
      nodes: flowNodes,
      edges: flowEdges,
      metadataMap: meta,
      totalEntities: totalCount,
      truncatedCount: omitted,
      relationshipRows: rows,
    };
  }, [filterCategory, investigation, showAllNodes]);

  const selectedMeta = selectedNodeId ? metadataMap.get(selectedNodeId) : null;

  const iconForCategory = (cat: NodeCategory) => {
    switch (cat) {
      case 'sender':
        return <Globe className="w-3.5 h-3.5 text-accent" aria-hidden="true" />;
      case 'message':
        return <Mail className="w-3.5 h-3.5 text-status-info-fg" aria-hidden="true" />;
      case 'auth':
        return <Shield className="w-3.5 h-3.5 text-verdict-benign-fg" aria-hidden="true" />;
      case 'attachment':
        return <FileText className="w-3.5 h-3.5 text-verdict-malicious-fg" aria-hidden="true" />;
      case 'hop':
        return <Route className="w-3.5 h-3.5 text-status-info-fg" aria-hidden="true" />;
      case 'verdict':
        return <ShieldCheck className="w-3.5 h-3.5 text-verdict-benign-fg" aria-hidden="true" />;
      default:
        return <ExternalLink className="w-3.5 h-3.5 text-verdict-suspicious-fg" aria-hidden="true" />;
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-ink-primary">Entity Relationship Graph</h2>
          <p className="text-xs text-ink-muted">
            Evidence topology connecting sender, message, authentication, relays, attachments, and indicators ({nodes.length} of {totalEntities} nodes shown).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-xs" role="group" aria-label="Graph category filters">
          {(['all', 'auth', 'indicator', 'attachment', 'hop'] as const).map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => {
                setFilterCategory(cat);
                setSelectedNodeId(null);
              }}
              aria-pressed={filterCategory === cat}
              className={cn(
                'px-3 min-h-[34px] rounded-md border text-xs font-medium capitalize transition-colors',
                filterCategory === cat
                  ? 'bg-accent/15 text-accent border-accent/40 font-semibold'
                  : 'bg-surface-elevated text-ink-secondary border-line-subtle hover:text-ink-primary',
              )}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Legend */}
      <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted" aria-label="Graph node legend">
        {LEGEND_ITEMS.map((item) => (
          <span key={item.category} className="inline-flex items-center gap-1.5">
            <span className={cn('w-2.5 h-2.5 rounded-full', item.dotClass)} aria-hidden="true" />
            <span>{item.label}</span>
          </span>
        ))}
      </div>

      {(truncatedCount > 0 || showAllNodes) && totalEntities > MAX_GRAPH_NODES && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-status-warning-border bg-status-warning-bg px-3.5 py-2.5 text-xs text-status-warning-fg"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>
              {showAllNodes
                ? `Showing all ${totalEntities} nodes (cap bypassed).`
                : `Graph capped at ${MAX_GRAPH_NODES} nodes (${truncatedCount} more hidden; filter by category to inspect subsets).`}
            </span>
          </span>
          <button
            type="button"
            onClick={() => setShowAllNodes((prev) => !prev)}
            className="px-2.5 py-1 rounded border border-status-warning-border bg-surface-raised text-ink-primary font-medium hover:bg-surface-elevated transition-colors"
          >
            {showAllNodes ? `Cap at ${MAX_GRAPH_NODES}` : `${truncatedCount} more hidden · Show all`}
          </button>
        </div>
      )}

      <div className="h-[460px] w-full rounded-lg border border-line-subtle bg-surface-inset overflow-hidden">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={(_evt, node) => setSelectedNodeId(node.id)}
          fitView
          minZoom={0.2}
          maxZoom={1.8}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="var(--border-subtle)" gap={18} />
          <Controls />
        </ReactFlow>
      </div>

      {/* Keyboard-accessible entity selector strip */}
      <div className="space-y-1.5">
        <div className="text-xs font-medium text-ink-secondary">Keyboard node selector</div>
        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Graph nodes list">
          {nodes.map((node) => {
            const meta = metadataMap.get(node.id);
            if (!meta) return null;
            const active = selectedNodeId === node.id;
            return (
              <button
                key={node.id}
                type="button"
                onClick={() => setSelectedNodeId(node.id)}
                aria-pressed={active}
                className={cn(
                  'inline-flex items-center gap-1.5 px-2.5 py-1.5 min-h-[32px] rounded-md text-xs font-mono border transition-colors',
                  active
                    ? 'border-accent bg-accent/15 text-accent font-medium'
                    : 'border-line-subtle bg-surface-elevated text-ink-secondary hover:text-ink-primary',
                )}
              >
                {iconForCategory(meta.category)}
                <span className="truncate max-w-[220px]">{meta.title}</span>
              </button>
            );
          })}
        </div>
      </div>

      {selectedMeta && (
        <div
          role="region"
          aria-label="Selected graph node details"
          className="p-4 rounded-lg border border-line-subtle bg-surface-elevated space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line-subtle pb-2">
            <div className="flex items-center gap-2 text-xs font-mono font-semibold text-accent">
              {iconForCategory(selectedMeta.category)}
              <span>
                {selectedMeta.category.toUpperCase()} — {selectedMeta.title}
              </span>
            </div>
            <div className="flex items-center gap-3">
              {selectedMeta.searchTerm && (
                <Link
                  href={`/indicators?q=${encodeURIComponent(selectedMeta.searchTerm)}`}
                  className="text-xs font-medium text-accent hover:underline"
                >
                  Open in IOC Repository →
                </Link>
              )}
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="text-xs text-ink-muted hover:text-ink-primary px-2 py-1 rounded"
              >
                Close
              </button>
            </div>
          </div>
          <div className="grid sm:grid-cols-2 gap-2 text-xs font-mono">
            {Object.entries(selectedMeta.details).map(([k, v]) => (
              <div key={k} className="p-2.5 rounded-md bg-surface-raised border border-line-subtle break-all">
                <span className="text-ink-muted">{k}: </span>
                <span className="text-ink-primary">{String(v)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Accessible text alternative table of relationships */}
      <div className="space-y-2 pt-2">
        <h3 className="text-sm font-semibold text-ink-primary">
          Relationships table ({relationshipRows.length})
        </h3>
        <div className="overflow-x-auto rounded-lg border border-line-subtle bg-surface-raised">
          <table className="w-full text-left text-xs border-collapse" aria-label="Investigation entity relationships">
            <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
              <tr>
                <th scope="col" className="px-3 py-2.5">Source</th>
                <th scope="col" className="px-3 py-2.5">Relationship</th>
                <th scope="col" className="px-3 py-2.5">Target</th>
                <th scope="col" className="px-3 py-2.5">Assessment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle">
              {relationshipRows.map((row) => (
                <tr key={row.id}>
                  <td className="px-3 py-2 font-mono text-ink-secondary break-all">{row.source}</td>
                  <td className="px-3 py-2 text-ink-muted whitespace-nowrap">{row.relationship}</td>
                  <td className="px-3 py-2 font-mono text-ink-primary break-all">
                    <DefangedValue value={row.target} kind="text" allowReveal={false} />
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    <Chip
                      label={row.severity === 'threat' ? 'Risk signal' : row.severity === 'warn' ? 'Inspect' : 'Pass'}
                      tone={row.severity === 'threat' ? 'fail' : row.severity === 'warn' ? 'warning' : 'pass'}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
