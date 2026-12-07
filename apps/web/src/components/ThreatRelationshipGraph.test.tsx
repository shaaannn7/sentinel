import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { MAX_GRAPH_NODES, ThreatRelationshipGraph } from './ThreatRelationshipGraph';

vi.mock('@xyflow/react', () => ({
  Position: { Left: 'left', Right: 'right' },
  MarkerType: { ArrowClosed: 'arrowclosed' },
  Background: () => <div data-testid="rf-bg" />,
  Controls: () => <div data-testid="rf-controls" />,
  ReactFlow: ({
    nodes,
    onNodeClick,
    children,
  }: {
    nodes: Array<{ id: string; data: { label: string } }>;
    onNodeClick?: (e: unknown, node: { id: string }) => void;
    children?: React.ReactNode;
  }) => (
    <div data-testid="react-flow-canvas" data-node-count={nodes.length}>
      {nodes.map((n) => (
        <button key={n.id} type="button" onClick={() => onNodeClick?.({}, n)}>
          {n.data.label}
        </button>
      ))}
      {children}
    </div>
  ),
}));

describe('ThreatRelationshipGraph', () => {
  it('caps rendered nodes at MAX_GRAPH_NODES and announces truncation when exceeded', () => {
    const manyIndicators = Array.from({ length: 85 }, (_, idx) => ({
      id: `ind-${idx}`,
      type: 'URL',
      value: `https://sub${idx}.malicious.example/login`,
      confidence: 0.9,
      threatVerdict: 'malicious',
    }));

    render(
      <ThreatRelationshipGraph
        investigation={{
          id: 'inv-big',
          externalId: 'INV-BIG',
          subject: 'Massive IOC campaign',
          verdict: 'malicious',
          riskScore: 95,
          sender: 'attacker@evil.example',
          artifact: {
            indicators: manyIndicators,
            attachments: [],
            authResults: [],
            receivedHops: [],
          },
        }}
      />,
    );

    const canvas = screen.getByTestId('react-flow-canvas');
    expect(Number(canvas.getAttribute('data-node-count'))).toBeLessThanOrEqual(MAX_GRAPH_NODES);
    expect(screen.getByRole('status')).toHaveTextContent(`Graph capped at ${MAX_GRAPH_NODES} nodes`);
  });

  it('filters nodes by category and displays defanged details when selected', () => {
    render(
      <ThreatRelationshipGraph
        investigation={{
          id: 'inv-small',
          externalId: 'INV-SMALL',
          subject: 'Targeted spearphish',
          verdict: 'phishing',
          riskScore: 75,
          sender: 'hr@lookalike.example',
          artifact: {
            indicators: [
              {
                id: 'i1',
                type: 'URL',
                value: 'https://login.lookalike.example/reset',
                confidence: 0.9,
                threatVerdict: 'malicious',
              },
            ],
            attachments: [
              { id: 'a1', filename: 'invoice.html', size: 4096, isSuspicious: true, sha256: 'abc123' },
            ],
            authResults: [{ protocol: 'SPF', rawResult: 'fail', domain: 'lookalike.example' }],
            receivedHops: [],
          },
        }}
      />,
    );

    const indicatorFilter = screen.getByRole('button', { name: /^indicator$/i });
    fireEvent.click(indicatorFilter);

    const nodeButtons = screen.getAllByRole('button', { name: /INDICATOR: URL:/i });
    fireEvent.click(nodeButtons[0]);

    const inspector = screen.getByRole('region', { name: /selected graph node details/i });
    expect(inspector).toHaveTextContent('hxxps://login[.]lookalike[.]example/reset');
    expect(screen.getByRole('link', { name: /open in ioc repository/i })).toBeInTheDocument();
  });
});
