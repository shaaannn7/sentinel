import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import {
  Banner,
  Card,
  CopyButton,
  DefangedValue,
  KeyboardHint,
  KeyValueList,
  Page,
  RelativeTime,
  Section,
  SkeletonRows,
  SkeletonText,
  ThemeSwitch,
} from './index';
import { ThemeProvider } from '../../lib/theme/ThemeContext';

describe('Stage 1 Core Primitives & Token Hygiene', () => {
  it('defangs URLs, IPs, domains, and emails; copies defanged text; reveals raw without clickable links', () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    const onRevealRaw = vi.fn();

    const { container } = render(
      <DefangedValue
        value="https://evil.example.org/login"
        kind="url"
        onRevealRaw={onRevealRaw}
      />,
    );

    expect(screen.getByText('hxxps://evil[.]example[.]org/login')).toBeInTheDocument();
    expect(container.querySelector('a')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: /copy defanged value/i }));
    expect(writeText).toHaveBeenCalledWith('hxxps://evil[.]example[.]org/login');

    const revealBtn = screen.getByRole('button', { name: 'Show raw' });
    fireEvent.click(revealBtn);
    expect(onRevealRaw).toHaveBeenCalledWith('https://evil.example.org/login', 'url');
    expect(screen.getByText('https://evil.example.org/login')).toBeInTheDocument();
    expect(container.querySelector('a')).toBeNull();
  });

  it('defangs standalone IP and email addresses in DefangedValue', () => {
    render(
      <div>
        <DefangedValue value="198.51.100.7" kind="ip" />
        <DefangedValue value="phish@spoof-bank.example" kind="email" />
      </div>,
    );
    expect(screen.getByText('198[.]51[.]100[.]7')).toBeInTheDocument();
    expect(screen.getByText('phish[at]spoof-bank[.]example')).toBeInTheDocument();
  });

  it('renders RelativeTime with machine datetime attribute and absolute tooltip on focus', () => {
    render(<RelativeTime iso="2026-12-13T12:00:00Z" now={new Date('2026-12-13T12:30:00Z')} />);
    const timeEl = screen.getByText(/30 minutes ago/i);
    expect(timeEl.tagName.toLowerCase()).toBe('time');
    expect(timeEl).toHaveAttribute('datetime', '2026-12-13T12:00:00.000Z');
    fireEvent.focus(timeEl);
    expect(screen.getByRole('tooltip')).toHaveTextContent('2026-12-13 12:00 UTC');
  });

  it('renders Page, Section, Card, KeyValueList, Banner, CopyButton, Skeleton, and KeyboardHint', () => {
    render(
      <Page.Frame>
        <Page.Header eyebrow="Queue" title="Overview" description="Operational workspace" />
        <Page.Body>
          <Section title="Facts">
            <Card>
              <Card.Body>
                <KeyValueList>
                  <KeyValueList.Item label="Investigation ID" mono>
                    INV-001
                  </KeyValueList.Item>
                </KeyValueList>
                <CopyButton value="INV-001" label="Copy" showText />
                <KeyboardHint keys={['g', 'o']} label="Overview" />
                <Banner tone="warning" title="Caution">
                  Review external domain.
                </Banner>
                <SkeletonText lines={2} />
                <SkeletonRows rows={1} />
              </Card.Body>
            </Card>
          </Section>
        </Page.Body>
      </Page.Frame>,
    );

    expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Facts' })).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Review external domain.');
    expect(screen.getByText('INV-001')).toBeInTheDocument();
  });

  it('switches dark/light/system theme cleanly via ThemeProvider and ThemeSwitch', () => {
    render(
      <ThemeProvider defaultTheme="dark">
        <ThemeSwitch />
      </ThemeProvider>,
    );
    const lightBtn = screen.getByRole('button', { name: 'Light' });
    fireEvent.click(lightBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(lightBtn).toHaveAttribute('aria-pressed', 'true');
  });

  it('enforces zero raw hex literals and zero sub-12px font classes in src/components/ui', () => {
    const uiDir = path.resolve(__dirname);
    for (const file of fs.readdirSync(uiDir)) {
      if (!file.endsWith('.tsx') || file.endsWith('.test.tsx')) continue;
      const src = fs.readFileSync(path.join(uiDir, file), 'utf8');
      expect(src, `${file} contains raw hex literal`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
      expect(src, `${file} contains <12px font class`).not.toMatch(/text-\[(9|10|11)px\]/);
    }
  });
});
