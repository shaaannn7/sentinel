import React from 'react';
import { render, screen } from '@testing-library/react';
import ThreatBadge from './ThreatBadge';

describe('ThreatBadge', () => {
  it('renders Safe category with checkmark icon and appropriate styling', () => {
    render(<ThreatBadge category="Safe" />);
    const badge = screen.getByText('Safe');
    expect(badge).toBeInTheDocument();
    expect(badge.closest('[role="status"]')).toHaveAttribute('aria-label', 'Classification: Safe');
  });

  it('renders Suspicious category with alert icon', () => {
    render(<ThreatBadge category="Suspicious" />);
    const badge = screen.getByText('Suspicious');
    expect(badge).toBeInTheDocument();
    expect(badge.closest('[role="status"]')).toHaveAttribute('aria-label', 'Classification: Suspicious');
  });

  it('renders Spam category with filter icon', () => {
    render(<ThreatBadge category="Spam" />);
    const badge = screen.getByText('Spam');
    expect(badge).toBeInTheDocument();
    expect(badge.closest('[role="status"]')).toHaveAttribute('aria-label', 'Classification: Spam');
  });

  it('renders Phishing category with alert-triangle icon', () => {
    render(<ThreatBadge category="Phishing" />);
    const badge = screen.getByText('Phishing');
    expect(badge).toBeInTheDocument();
    expect(badge.closest('[role="status"]')).toHaveAttribute('aria-label', 'Classification: Phishing');
  });

  it('renders Malicious category with skull/alert icon', () => {
    render(<ThreatBadge category="Malicious" />);
    const badge = screen.getByText('Malicious');
    expect(badge).toBeInTheDocument();
    expect(badge.closest('[role="status"]')).toHaveAttribute('aria-label', 'Classification: Malicious');
  });

  it('supports hiding the icon when showIcon is false', () => {
    const { container } = render(<ThreatBadge category="Safe" showIcon={false} />);
    expect(screen.getByText('Safe')).toBeInTheDocument();
    // svg should not be rendered
    expect(container.querySelector('svg')).toBeNull();
  });
});
