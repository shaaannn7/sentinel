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
import { defangUrl } from '../lib/utils/security';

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

export const ThreatRelationshipGraph: React.FC<ThreatGraphProps> = ({ investigation }) => {
  const [filterCategory, setFilterCategory] = useState<'all' | 'auth' | 'indicator' | 'attachment' | 'hop'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const { nodes, edges, metadataMap, totalEntities, truncatedCount } = useMemo(() => {
    const sender = investigation.sender || 'unknown@sender';
    const senderDomain = sender.includes('@') ? sender.split('@')[1] : sender;
    const indicators = investigation.artifact?.indicators || [];
    const attachments = investigation.artifact?.attachments || [];
    const authResults = investigation.artifact?.authResults || [];
    const hops = investigation.artifact?.receivedHops || [];

    const filteredAuth = filterCategory === 'all' || filterCategory === 'auth' ? authResults : [];
    const filteredInds = filterCategory === 'all' || filterCategory === 'indicator' ? indicators : [];
    const filteredAtts = filterCategory === 'all' || filterCategory === 'attachment' ? attachments : [];
    const filteredHops = filterCategory === 'all' || filterCategory === 'hop' ? hops : [];

    const coreCount = 3; // sender + message + verdict
    const totalCount =
      coreCount + filteredAuth.length + filteredAtts.length + filteredInds.length + filteredHops.length;

    const remainingAfterCore = Math.max(0, MAX_GRAPH_NODES - coreCount);
    let budget = remainingAfterCore;

    const takeAuth = filteredAuth.slice(0, Math.min(filteredAuth.length, 6));
    budget = Math.max(0, budget - takeAuth.length);

    const takeAtts = filteredAtts.slice(0, Math.min(filteredAtts.length, budget));
    budget = Math.max(0, budget - takeAtts.length);

    const takeHops = filteredHops.slice(0, Math.min(filteredHops.length, Math.min(10, budget)));
    budget = Math.max(0, budget - takeHops.length);

    const takeInds = filteredInds.slice(0, budget);

    const meta = new Map<string, GraphMetadata>();
    const flowNodes: Node[] = [];
    const flowEdges: Edge[] = [];
    const isHighRisk = investigation.riskScore >= 50 || ['malicious', 'phishing'].includes(investigation.verdict.toLowerCase());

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
          color: '#e2e8f0',
          border: `1px solid ${borderColor}`,
          borderRadius: '10px',
          fontSize: '11px',
          fontFamily: 'ui-monospace, SFMono-Regular, monospace',
          padding: '8px 10px',
          width: 210,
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
        title: senderDomain,
        subtitle: sender,
        severity: isHighRisk ? 'threat' : 'safe',
        details: { address: sender, domain: senderDomain },
        searchTerm: senderDomain,
      },
      isHighRisk ? '#fb7185' : '#38bdf8',
      '#0f172a',
    );

    pushNode(
      'message',
      280,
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
      '#a78bfa',
      '#131b2e',
    );

    flowEdges.push({
      id: 'e-sender-msg',
      source: 'sender',
      target: 'message',
      animated: isHighRisk,
      markerEnd: { type: MarkerType.ArrowClosed },
      style: { stroke: '#64748b' },
    });

    const entityItems: Array<{
      id: string;
      data: GraphMetadata;
      border: string;
      bg: string;
    }> = [];

    takeAuth.forEach((auth, idx) => {
      const passed = (auth.rawResult || auth.overall || '').toLowerCase() === 'pass';
      entityItems.push({
        id: `auth-${idx}`,
        border: passed ? '#34d399' : '#f87171',
        bg: '#111c2d',
        data: {
          category: 'auth',
          title: `${auth.protocol || 'AUTH'} (${auth.rawResult || auth.overall || 'none'})`,
          subtitle: auth.domain || senderDomain,
          severity: passed ? 'safe' : 'threat',
          details: {
            protocol: auth.protocol || 'AUTH',
            result: auth.rawResult || auth.overall || 'none',
            domain: auth.domain || senderDomain,
          },
        },
      });
    });

    takeAtts.forEach((att, idx) => {
      entityItems.push({
        id: `att-${att.id || idx}`,
        border: att.isSuspicious ? '#fb7185' : '#64748b',
        bg: att.isSuspicious ? '#2a121b' : '#111c2d',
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
      entityItems.push({
        id: `hop-${idx}`,
        border: '#38bdf8',
        bg: '#0f172a',
        data: {
          category: 'hop',
          title: `Hop #${hop.index}: ${hop.from}`,
          subtitle: `by ${hop.by}`,
          severity: 'warn',
          details: {
            hop_number: hop.index,
            from_host: hop.from,
            by_host: hop.by,
            ip_address: hop.ipAddress || 'unknown',
            timestamp: hop.timestamp || 'unknown',
          },
          searchTerm: hop.ipAddress || hop.from,
        },
      });
    });

    takeInds.forEach((ind, idx) => {
      const displayVal = ind.type === 'URL' ? defangUrl(ind.value) : ind.value;
      const isMal = (ind.threatVerdict || '').toLowerCase() === 'malicious';
      entityItems.push({
        id: `ind-${ind.id || idx}`,
        border: isMal ? '#fb7185' : '#fbbf24',
        bg: isMal ? '#2a121b' : '#171b26',
        data: {
          category: 'indicator',
          title: `${ind.type}: ${displayVal.slice(0, 28)}`,
          subtitle: displayVal,
          severity: isMal ? 'threat' : 'warn',
          details: {
            type: ind.type,
            value: displayVal,
            verdict: ind.threatVerdict || 'unknown',
            confidence: ind.confidence,
          },
          searchTerm: displayVal,
        },
      });
    });

    const cols = Math.max(1, Math.ceil(entityItems.length / 8));
    entityItems.forEach((item, idx) => {
      const colIdx = Math.floor(idx / 8);
      const rowIdx = idx % 8;
      const x = 560 + colIdx * 240;
      const y = 30 + rowIdx * 76;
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
        style: { stroke: '#475569' },
      });
    });

    const verdictX = 560 + cols * 240 + 40;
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
      isHighRisk ? '#fb7185' : '#34d399',
      isHighRisk ? '#351420' : '#0f2920',
    );

    if (entityItems.length === 0) {
      flowEdges.push({
        id: 'e-msg-verdict',
        source: 'message',
        target: 'verdict',
        markerEnd: { type: MarkerType.ArrowClosed },
        style: { stroke: '#64748b' },
      });
    }

    const rendered = flowNodes.length;
    const omitted = Math.max(0, totalCount - rendered);

    return {
      nodes: flowNodes,
      edges: flowEdges,
      metadataMap: meta,
      totalEntities: totalCount,
      truncatedCount: omitted,
    };
  }, [filterCategory, investigation]);

  const selectedMeta = selectedNodeId ? metadataMap.get(selectedNodeId) : null;

  const iconForCategory = (cat: NodeCategory) => {
    switch (cat) {
      case 'sender':
        return <Globe className="w-3.5 h-3.5 text-accent-cyan" />;
      case 'message':
        return <Mail className="w-3.5 h-3.5 text-accent-purple" />;
      case 'auth':
        return <Shield className="w-3.5 h-3.5 text-accent-green" />;
      case 'attachment':
        return <FileText className="w-3.5 h-3.5 text-accent-red" />;
      case 'hop':
        return <Route className="w-3.5 h-3.5 text-blue-400" />;
      case 'verdict':
        return <ShieldCheck className="w-3.5 h-3.5 text-accent-green" />;
      default:
        return <ExternalLink className="w-3.5 h-3.5 text-accent-amber" />;
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold text-white">Entity Relationship Graph</h3>
          <p className="text-xs text-text-muted">
            Interactive evidence topology linking sender, message, authentication, relays, attachments, and IOCs ({nodes.length} nodes rendered).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono" role="group" aria-label="Graph category filters">
          {(['all', 'auth', 'indicator', 'attachment', 'hop'] as const).map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setFilterCategory(cat)}
              className={`px-2.5 py-1 rounded border transition-colors uppercase ${
                filterCategory === cat
                  ? 'bg-accent-cyan/15 text-accent-cyan border-accent-cyan/40 font-semibold'
                  : 'bg-bg-primary text-text-secondary border-border-default hover:text-text-primary'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {truncatedCount > 0 && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-lg border border-accent-amber/30 bg-accent-amber/10 px-3 py-2 text-xs font-mono text-accent-amber"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>
            Graph capped at {MAX_GRAPH_NODES} nodes for responsiveness ({truncatedCount} of {totalEntities} entities omitted; filter by category to inspect specific subsets).
          </span>
        </div>
      )}

      <div className="h-[460px] w-full rounded-xl border border-border-default bg-[#090e1a] overflow-hidden">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={(_evt, node) => setSelectedNodeId(node.id)}
          fitView
          minZoom={0.2}
          maxZoom={1.8}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#1e293b" gap={18} />
          <Controls />
        </ReactFlow>
      </div>

      {/* Keyboard-accessible entity selector strip */}
      <div className="flex flex-wrap gap-1.5" aria-label="Graph nodes list">
        {nodes.map((node) => {
          const meta = metadataMap.get(node.id);
          if (!meta) return null;
          const active = selectedNodeId === node.id;
          return (
            <button
              key={node.id}
              type="button"
              onClick={() => setSelectedNodeId(node.id)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-mono border transition-colors ${
                active
                  ? 'border-accent-cyan bg-accent-cyan/15 text-accent-cyan'
                  : 'border-border-default bg-bg-primary/70 text-text-secondary hover:text-text-primary'
              }`}
            >
              {iconForCategory(meta.category)}
              <span className="truncate max-w-[200px]">{meta.title}</span>
            </button>
          );
        })}
      </div>

      {selectedMeta && (
        <div
          role="region"
          aria-label="Selected graph node details"
          className="p-4 rounded-xl border border-border-default bg-bg-primary/80 space-y-3"
        >
          <div className="flex items-center justify-between border-b border-border-default pb-2">
            <div className="flex items-center gap-2 text-xs font-mono font-semibold text-accent-cyan">
              {iconForCategory(selectedMeta.category)}
              <span>
                {selectedMeta.category.toUpperCase()} — {selectedMeta.title}
              </span>
            </div>
            <div className="flex items-center gap-3">
              {selectedMeta.searchTerm && (
                <Link
                  href={`/indicators?q=${encodeURIComponent(selectedMeta.searchTerm)}`}
                  className="text-xs font-mono text-accent-cyan hover:underline"
                >
                  Open in IOC Repository →
                </Link>
              )}
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="text-xs font-mono text-text-muted hover:text-text-primary"
              >
                Close
              </button>
            </div>
          </div>
          <div className="grid sm:grid-cols-2 gap-2 text-xs font-mono">
            {Object.entries(selectedMeta.details).map(([k, v]) => (
              <div key={k} className="p-2 rounded bg-bg-secondary border border-border-default/60 break-all">
                <span className="text-text-muted">{k}: </span>
                <span className="text-text-primary">{String(v)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
