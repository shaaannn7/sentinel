import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

type Rgb = [number, number, number];

function parseBlockTokens(css: string, selectorStart: string): Record<string, string> {
  const startIdx = css.indexOf(selectorStart);
  if (startIdx === -1) throw new Error(`Missing CSS selector block: ${selectorStart}`);
  const openIdx = css.indexOf('{', startIdx);
  let depth = 0;
  let endIdx = -1;
  for (let i = openIdx; i < css.length; i++) {
    if (css[i] === '{') depth++;
    if (css[i] === '}') {
      depth--;
      if (depth === 0) {
        endIdx = i;
        break;
      }
    }
  }
  const body = css.slice(openIdx + 1, endIdx);
  const tokens: Record<string, string> = {};
  for (const match of body.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    tokens[match[1]] = match[2].trim();
  }
  return tokens;
}

function hexToRgb(hex: string): Rgb {
  const clean = hex.replace('#', '');
  if (clean.length !== 6) throw new Error(`Expected 6-digit hex, got: ${hex}`);
  return [
    parseInt(clean.slice(0, 2), 16) / 255,
    parseInt(clean.slice(2, 4), 16) / 255,
    parseInt(clean.slice(4, 6), 16) / 255,
  ];
}

function relativeLuminance([r, g, b]: Rgb): number {
  const lin = (c: number) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(hexToRgb(fgHex));
  const l2 = relativeLuminance(hexToRgb(bgHex));
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

describe('Design tokens WCAG 2.2 AA contrast enforcement', () => {
  const css = fs.readFileSync(path.resolve(__dirname, 'tokens.css'), 'utf8');
  const darkTokens = parseBlockTokens(css, ':root,\n:root[data-theme="dark"]');
  const lightTokens = parseBlockTokens(css, ':root[data-theme="light"]');
  const systemLightTokens = parseBlockTokens(css, ':root[data-theme="system"]');

  const themes = [
    { name: 'dark', tokens: darkTokens },
    { name: 'light', tokens: lightTokens },
    { name: 'system-light', tokens: systemLightTokens },
  ];

  const surfaceKeys = ['--bg-surface', '--bg-surface-raised', '--bg-surface-elevated', '--bg-surface-inset'];
  const textKeys = ['--text-primary', '--text-secondary', '--text-muted'];

  it.each(themes)('enforces >= 4.5:1 normal text contrast across all surfaces in $name theme', ({ tokens }) => {
    for (const surfaceKey of surfaceKeys) {
      for (const textKey of textKeys) {
        const ratio = contrastRatio(tokens[textKey], tokens[surfaceKey]);
        expect(ratio, `${textKey} (${tokens[textKey]}) on ${surfaceKey} (${tokens[surfaceKey]})`).toBeGreaterThanOrEqual(4.5);
      }
      expect(
        contrastRatio(tokens['--accent'], tokens[surfaceKey]),
        `--accent on ${surfaceKey}`,
      ).toBeGreaterThanOrEqual(4.5);
      expect(
        contrastRatio(tokens['--focus-ring'], tokens[surfaceKey]),
        `--focus-ring on ${surfaceKey}`,
      ).toBeGreaterThanOrEqual(3.0);
      expect(
        contrastRatio(tokens['--border-control'], tokens[surfaceKey]),
        `--border-control on ${surfaceKey}`,
      ).toBeGreaterThanOrEqual(3.0);
    }
  });

  it.each(themes)('enforces >= 4.5:1 text contrast on accent buttons, verdicts, and status banners in $name theme', ({ tokens }) => {
    expect(contrastRatio(tokens['--accent-fg'], tokens['--accent'])).toBeGreaterThanOrEqual(4.5);

    const verdicts = ['malicious', 'phishing', 'suspicious', 'benign', 'unknown'] as const;
    for (const v of verdicts) {
      const fg = tokens[`--verdict-${v}-fg`];
      const bg = tokens[`--verdict-${v}-bg`];
      expect(contrastRatio(fg, bg), `verdict ${v} fg/bg`).toBeGreaterThanOrEqual(4.5);
    }

    const statuses = ['info', 'success', 'warning', 'error'] as const;
    for (const s of statuses) {
      const fg = tokens[`--status-${s}-fg`];
      const bg = tokens[`--status-${s}-bg`];
      expect(contrastRatio(fg, bg), `status ${s} fg/bg`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('keeps rgb channel tokens synchronized with hex tokens', () => {
    for (const { name, tokens } of themes) {
      for (const [key, val] of Object.entries(tokens)) {
        if (!key.endsWith('-rgb')) continue;
        const hexKey = key.replace(/-rgb$/, '');
        const hex = tokens[hexKey];
        expect(hex, `${name}: missing hex token ${hexKey}`).toBeDefined();
        const [r, g, b] = val.split(/\s+/).map(Number);
        const expected = hex
          .replace('#', '')
          .match(/.{2}/g)!
          .map((p) => parseInt(p, 16));
        expect([r, g, b], `${name}: ${key} must match ${hexKey}`).toEqual(expected);
      }
    }
  });
});
