import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { supportsViewTransitions, withViewTransition } from './viewTransitions';

function listTsxFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listTsxFiles(full));
    } else if (/\.(ts|tsx)$/.test(entry.name) && !/\.test\.(ts|tsx)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

const origMatchMedia = window.matchMedia;

function mockMatchMedia(reduced: boolean) {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: (query: string) =>
      ({
        matches: reduced && query.includes('prefers-reduced-motion: reduce'),
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      }) as unknown as MediaQueryList,
  });
}

describe('Stage 6 View Transitions & Motion/Token hygiene', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: origMatchMedia,
    });
    delete (document as unknown as { startViewTransition?: unknown }).startViewTransition;
  });

  it('calls document.startViewTransition when supported and reduced motion is off', async () => {
    const spy = vi.fn((cb: () => Promise<void> | void) => {
      const done = Promise.resolve(cb());
      return { finished: done, ready: done, updateCallbackDone: done };
    });
    (document as unknown as { startViewTransition?: unknown }).startViewTransition = spy;
    mockMatchMedia(false);

    expect(supportsViewTransitions()).toBe(true);
    const val = await withViewTransition(() => 'navigated');
    expect(val).toBe('navigated');
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it('bypasses View Transitions when prefers-reduced-motion is reduce', async () => {
    const spy = vi.fn();
    (document as unknown as { startViewTransition?: unknown }).startViewTransition = spy;
    mockMatchMedia(true);

    const val = await withViewTransition(() => 'instant');
    expect(val).toBe('instant');
    expect(spy).not.toHaveBeenCalled();
  });

  it('eliminates all legacy palette classes and looping animate-pulse across pages and components', () => {
    const root = process.cwd();
    const files = [
      ...listTsxFiles(path.join(root, 'pages')),
      ...listTsxFiles(path.join(root, 'src', 'components')),
    ];
    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      expect(content, `${file} should have no animate-pulse`).not.toMatch(/animate-pulse/);
      expect(content, `${file} should have no animate-bounce`).not.toMatch(/animate-bounce/);
      expect(content, `${file} should have no bg-bg-*`).not.toMatch(/bg-bg-/);
      expect(content, `${file} should have no text-text-*`).not.toMatch(/text-text-/);
      expect(content, `${file} should have no border-border-*`).not.toMatch(/border-border-/);
      expect(content, `${file} should have no legacy accent-*`).not.toMatch(
        /accent-(cyan|green|red|amber|purple|mint)/,
      );
    }
  });
});
