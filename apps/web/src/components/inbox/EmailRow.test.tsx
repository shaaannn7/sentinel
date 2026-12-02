import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import EmailRow from './EmailRow';
import type { InboxEmail } from '../../lib/inbox/types';

const mockEmail: InboxEmail = {
  id: 'test-row-1',
  investigationId: 'inv-row-1',
  externalId: 'EXT-1',
  subject: 'Suspicious invoice attached for payment',
  senderName: 'Accounts Payable',
  senderAddress: 'ap-billing@external-spoof.com',
  recipient: 'analyst@sentinel-defense.org',
  date: '2026-10-10T14:30:00Z',
  preview: 'Please find the attached invoice for immediate settlement.',
  bodyText: 'Please find the attached invoice for immediate settlement.',
  displayCategory: 'Phishing',
  backendVerdict: 'phishing',
  riskScore: 92,
  confidence: 'HIGH',
  isRead: false,
  isStarred: false,
  hasAttachments: true,
  attachments: [
    {
      filename: 'invoice.pdf',
      size: 1024,
      mimeType: 'application/pdf',
      isSuspicious: false,
    },
  ],
  authSummary: {
    spf: 'fail',
    dkim: 'none',
    dmarc: 'fail',
  },
  signals: [],
  isDemo: false,
};

describe('EmailRow', () => {
  it('renders email sender, subject, and preview snippet', () => {
    const onSelect = jest.fn();
    const onToggleStar = jest.fn();

    render(
      <EmailRow
        email={mockEmail}
        isSelected={false}
        onSelect={onSelect}
        onToggleStar={onToggleStar}
      />
    );

    expect(screen.getByText('Accounts Payable')).toBeInTheDocument();
    expect(screen.getByText('Suspicious invoice attached for payment')).toBeInTheDocument();
    expect(screen.getByText(/Please find the attached invoice/i)).toBeInTheDocument();
    expect(screen.getByText('Phishing')).toBeInTheDocument();
  });

  it('calls onSelect when row is clicked', () => {
    const onSelect = jest.fn();
    const onToggleStar = jest.fn();

    render(
      <EmailRow
        email={mockEmail}
        isSelected={false}
        onSelect={onSelect}
        onToggleStar={onToggleStar}
      />
    );

    const row = screen.getByRole('button', { name: /Accounts Payable/i });
    fireEvent.click(row);
    expect(onSelect).toHaveBeenCalledWith(mockEmail);
  });

  it('calls onToggleStar and stops propagation when star is clicked', () => {
    const onSelect = jest.fn();
    const onToggleStar = jest.fn();

    render(
      <EmailRow
        email={mockEmail}
        isSelected={false}
        onSelect={onSelect}
        onToggleStar={onToggleStar}
      />
    );

    const starBtn = screen.getByLabelText(/Star message/i);
    fireEvent.click(starBtn);
    expect(onToggleStar).toHaveBeenCalled();
    expect(onSelect).not.toHaveBeenCalled();
  });

  it('renders unread indicator when email is unread', () => {
    render(
      <EmailRow
        email={{ ...mockEmail, isRead: false }}
        isSelected={false}
        onSelect={jest.fn()}
        onToggleStar={jest.fn()}
      />
    );

    expect(screen.getByLabelText('Unread message')).toBeInTheDocument();
  });

  it('handles keyboard navigation with Enter or Space key', () => {
    const onSelect = jest.fn();

    render(
      <EmailRow
        email={mockEmail}
        isSelected={false}
        onSelect={onSelect}
        onToggleStar={jest.fn()}
      />
    );

    const row = screen.getByRole('button', { name: /Accounts Payable/i });
    fireEvent.keyDown(row, { key: 'Enter' });
    expect(onSelect).toHaveBeenCalledWith(mockEmail);

    fireEvent.keyDown(row, { key: ' ' });
    expect(onSelect).toHaveBeenCalledTimes(2);
  });
});
