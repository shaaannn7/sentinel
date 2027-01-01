import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Chip, ScoreBar, VerdictBadge, normalizeVerdictVariant, toneFromAuthResult } from './index';

describe('VerdictBadge, ScoreBar & Chip', () => {
  it('renders SENTINEL CLI verdict symbols alongside text labels', () => {
    const { rerender } = render(<VerdictBadge verdict="malicious" />);
    expect(screen.getByText('▲')).toBeInTheDocument();
    expect(screen.getByText('MALICIOUS')).toBeInTheDocument();

    rerender(<VerdictBadge verdict="suspicious" />);
    expect(screen.getByText('●')).toBeInTheDocument();
    expect(screen.getByText('SUSPICIOUS')).toBeInTheDocument();

    rerender(<VerdictBadge verdict="benign" />);
    expect(screen.getByText('✓')).toBeInTheDocument();
    expect(screen.getByText('BENIGN')).toBeInTheDocument();

    rerender(<VerdictBadge verdict="unknown" />);
    expect(screen.getByText('?')).toBeInTheDocument();
    expect(screen.getByText('UNKNOWN')).toBeInTheDocument();
  });

  it('normalizes legacy or mixed-case backend verdict values cleanly', () => {
    expect(normalizeVerdictVariant('SAFE')).toBe('benign');
    expect(normalizeVerdictVariant('spam')).toBe('suspicious');
    expect(normalizeVerdictVariant('phishing')).toBe('phishing');
    expect(normalizeVerdictVariant(undefined)).toBe('unknown');
  });

  it('renders ScoreBar meter attributes, clamped percentage, and thresholds', () => {
    const { container } = render(
      <ScoreBar score={125} verdict="malicious" showThresholds label="Case risk score" />,
    );
    const meter = screen.getByRole('meter', { name: 'Case risk score' });
    expect(meter).toHaveAttribute('aria-valuenow', '100');
    expect(meter).toHaveAttribute('aria-valuemax', '100');
    expect(container.querySelectorAll('[title*="threshold"]').length).toBe(3);
  });

  it('maps SPF/DKIM/DMARC auth strings to semantic Chip tones', () => {
    expect(toneFromAuthResult('PASS')).toBe('pass');
    expect(toneFromAuthResult('fail')).toBe('fail');
    expect(toneFromAuthResult('softfail')).toBe('warning');
    expect(toneFromAuthResult('none')).toBe('neutral');

    render(<Chip label="DMARC" value="FAIL" tone={toneFromAuthResult('fail')} />);
    expect(screen.getByText('DMARC')).toBeInTheDocument();
    expect(screen.getByText('FAIL')).toBeInTheDocument();
  });
});
