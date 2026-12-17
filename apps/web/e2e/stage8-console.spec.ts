import fs from 'node:fs';
import { expect, test, type Browser, type Page } from '@playwright/test';

const OWNER_EMAIL = 'e2e-owner@sentinel.local';
const OWNER_PASSWORD = 'E2EOwnerPassword!2026';
const VIEWER_EMAIL = 'e2e-viewer@sentinel.local';
const VIEWER_PASSWORD = 'E2EViewerPassword!2026';

async function ensureViewerAccount(browser: Browser, baseURL: string): Promise<void> {
  const ctx = await browser.newContext({ baseURL });
  try {
    const loginRes = await ctx.request.post('/api/v1/auth/login', {
      data: {
        email: OWNER_EMAIL,
        password: OWNER_PASSWORD,
        tenant_slug: 'default',
      },
    });
    expect(loginRes.ok()).toBe(true);

    const cookies = await ctx.cookies();
    const csrf = cookies.find((c) => c.name === 'sentinel_csrf')?.value || '';

    const createRes = await ctx.request.post('/api/v1/users', {
      headers: csrf ? { 'X-CSRF-Token': decodeURIComponent(csrf) } : {},
      data: {
        display_name: 'E2E Viewer',
        email: VIEWER_EMAIL,
        password: VIEWER_PASSWORD,
        role: 'viewer',
      },
    });
    expect([200, 201, 409]).toContain(createRes.status());
  } finally {
    await ctx.close();
  }
}

async function runAxeAndOverflowAudit(page: Page, label: string): Promise<void> {
  const axePath = require.resolve('axe-core');
  expect(fs.existsSync(axePath)).toBe(true);
  await page.addScriptTag({ path: axePath });

  const audit = await page.evaluate(async () => {
    const overflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
    const axeGlobal = (window as unknown as {
      axe: {
        run: (
          doc: Document,
          opts: { runOnly: { type: string; values: string[] } },
        ) => Promise<{
          violations: Array<{
            id: string;
            impact?: string;
            nodes: Array<{ target: string[] }>;
          }>;
        }>;
      };
    }).axe;
    const res = await axeGlobal.run(document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa'] },
    });
    const blocking = res.violations
      .filter((v) => v.impact === 'serious' || v.impact === 'critical')
      .map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(' ')).join('; ')}`);
    return { overflowPx, blocking };
  });

  expect(audit.overflowPx, `Horizontal overflow on ${label}`).toBeLessThanOrEqual(1);
  expect(audit.blocking, `WCAG AA serious/critical violations on ${label}`).toEqual([]);
}

function snapshotMasks(page: Page) {
  return [
    page.locator('time'),
    page.getByText(/INV-[A-Z0-9]{4,}/i),
    page.getByText(/^(Updated .+|Just updated)$/i),
    page.getByText(/Analysis:\s*\d+/i),
    page.locator('nav[aria-label="Breadcrumb"] a[href^="/investigations/"]'),
  ];
}

async function prepareForScreenshot(page: Page): Promise<void> {
  await page.evaluate(async () => {
    if (document.fonts?.ready) {
      await document.fonts.ready;
    }
  });
}

async function waitForSettledOverview(page: Page): Promise<void> {
  await expect(page.getByText('Stage8 Alert: Confirm Corporate Credentials').first()).toBeVisible({
    timeout: 10_000,
  });
  await expect(
    page.getByRole('region', { name: 'Attention summary' }).getByText(/Mail ingestion connectors|\d+\/\d+ active/i),
  ).toBeVisible({ timeout: 10_000 });
  await expect(
    page.getByText(/Metrics unavailable|Advisory model offline|Holdout classification/i).first(),
  ).toBeVisible({ timeout: 10_000 });
  await prepareForScreenshot(page);
}

test.describe('SENTINEL Stage 8 Comprehensive Console E2E & Visual Regression', () => {
  test('enforces signed-out redirect, open-redirect block, and Viewer RBAC restrictions with axe-core', async ({
    browser,
    page,
    baseURL,
  }) => {
    await ensureViewerAccount(browser, baseURL || 'http://127.0.0.1:13100');

    // 1. Signed-out visit to filtered queue redirects to /login preserving safe next query
    await page.goto('/investigations?verdict=malicious');
    await page.waitForURL(/\/login\?next=%2Finvestigations%3Fverdict%3Dmalicious/);

    // 2. Open-redirect defense with protocol-relative //evil.example -> lands on '/'
    await page.goto('/login?next=//evil.example');
    await page.fill('#login-email', VIEWER_EMAIL);
    await page.fill('#login-password', VIEWER_PASSWORD);
    await page.click('button[type="submit"]');
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByText(VIEWER_EMAIL, { exact: true })).toBeVisible({ timeout: 10_000 });

    // Viewer does not see Upload action on Overview
    await expect(page.getByRole('button', { name: 'Upload email' })).toHaveCount(0);

    // 3. Viewer direct navigation to /admin shows ForbiddenShell ('Access restricted') & passes axe
    await page.goto('/admin');
    await expect(page.getByRole('heading', { name: 'Access restricted' })).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('Admin or Owner')).toBeVisible();
    await runAxeAndOverflowAudit(page, 'viewer-admin-forbidden');

    // 4. Viewer direct navigation to /investigations/new is also restricted
    await page.goto('/investigations/new');
    await expect(page.getByRole('heading', { name: 'Access restricted' })).toBeVisible({ timeout: 10_000 });
  });

  test('covers compact Overview upload, Queue filters & j/k/Enter, all 9 tabs + feedback, palette, theme, reduced-motion, 390px mobile, and snapshots', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/login');
    await page.fill('#login-email', OWNER_EMAIL);
    await page.fill('#login-password', OWNER_PASSWORD);
    await page.click('button[type="submit"]');
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByText(OWNER_EMAIL, { exact: true })).toBeVisible({ timeout: 10_000 });

    // 1. Compact Overview UploadDropzone + Axe
    await expect(page.getByText('Submit an email for triage or drop a file anywhere')).toBeVisible();
    await runAxeAndOverflowAudit(page, 'overview-initial-dark');

    const emlPayload = [
      'From: Stage8 Alerts <security-alerts@stage8-phish.example>',
      'To: soc@company.example',
      'Subject: Stage8 Alert: Confirm Corporate Credentials',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset="utf-8"',
      '',
      '<html><body><p>Confirm identity urgently.</p><script>window.__stage8Xss=1;</script><a href="https://stage8-evil.example/login">https://corp-sso.example/login</a></body></html>',
    ].join('\r\n');

    await page.locator('input[type="file"]').setInputFiles({
      name: 'stage8-phish.eml',
      mimeType: 'message/rfc822',
      buffer: Buffer.from(emlPayload, 'utf-8'),
    });

    await page.waitForURL(/\/investigations\/[^/]+\/overview/, { timeout: 20_000 });
    const match = page.url().match(/\/investigations\/([^/]+)\/overview/);
    expect(match).not.toBeNull();
    const caseId = match![1];

    await expect(page.getByText(/Triggered Security Rules/i)).toBeVisible({ timeout: 10_000 });
    await prepareForScreenshot(page);
    await expect(page).toHaveScreenshot('detail-overview-dark.png', {
      animations: 'disabled',
      maxDiffPixelRatio: 0.01,
      mask: snapshotMasks(page),
    });

    // 2. Step through all 9 tabs + verify Email XSS sandbox + ReactFlow Graph + Report Feedback + Axe
    const tabs: Array<{ slug: string; axeCheck?: boolean }> = [
      { slug: 'overview', axeCheck: true },
      { slug: 'email', axeCheck: true },
      { slug: 'authentication' },
      { slug: 'indicators', axeCheck: true },
      { slug: 'timeline' },
      { slug: 'graph', axeCheck: true },
      { slug: 'report', axeCheck: true },
      { slug: 'ai', axeCheck: true },
      { slug: 'audit' },
    ];

    for (const tab of tabs) {
      await page.locator(`nav[aria-label="Investigation sections"] a[href="/investigations/${caseId}/${tab.slug}"]`).click();
      await page.waitForURL(new RegExp(`/investigations/${caseId}/${tab.slug}$`));

      if (tab.slug === 'email') {
        const iframe = page.locator('iframe[title="Sandboxed email HTML preview"]');
        await expect(iframe).toBeVisible();
        expect(await iframe.getAttribute('sandbox')).toBe('');
        const srcDoc = (await iframe.getAttribute('srcdoc')) || '';
        expect(srcDoc).not.toContain('<script');
        expect(srcDoc).toContain('hxxps://stage8-evil[.]example/login');
        const xssFlag = await page.evaluate(() => (window as unknown as { __stage8Xss?: number }).__stage8Xss ?? null);
        expect(xssFlag).toBeNull();
      } else if (tab.slug === 'graph') {
        await expect(page.locator('.react-flow')).toBeVisible({ timeout: 10_000 });
      } else if (tab.slug === 'report') {
        await page.selectOption('#fb-label', 'correct');
        await page.fill('#fb-reason', 'Stage8 E2E verified malicious mismatch');
        await page.getByRole('button', { name: /Submit Feedback/i }).click();
        await expect(page.getByText('Analyst feedback recorded.')).toBeVisible({ timeout: 10_000 });
        await expect(page.getByText('Stage8 E2E verified malicious mismatch')).toBeVisible();
      }

      if (tab.axeCheck) {
        await runAxeAndOverflowAudit(page, `detail-${tab.slug}`);
      }
    }

    // 3. Queue URL filter state + visual snapshot + j/k/Enter keyboard navigation
    await page.goto('/investigations?verdict=suspicious&mailbox=stage8-phish.example');
    await expect(page.locator('#filter-verdict')).toHaveValue('suspicious');
    await expect(page.locator('#filter-mailbox')).toHaveValue('stage8-phish.example');
    await expect(page.getByText('Stage8 Alert: Confirm Corporate Credentials').first()).toBeVisible({ timeout: 10_000 });

    await runAxeAndOverflowAudit(page, 'queue-filtered-dark');
    await prepareForScreenshot(page);
    await expect(page).toHaveScreenshot('queue-filtered-dark.png', {
      animations: 'disabled',
      maxDiffPixelRatio: 0.01,
      mask: snapshotMasks(page),
    });

    // Focus the keyboard-navigable table region, press j then Enter to open focused row
    const queueRegion = page.getByRole('region', { name: 'Investigation queue table' });
    await queueRegion.focus();
    await queueRegion.press('j');
    await queueRegion.press('Enter');
    await page.waitForURL(new RegExp(`/investigations/${caseId}/overview`), { timeout: 10_000 });

    // 4. Overview Dark -> Command Palette (Ctrl+K) -> Light Theme switch + Visual Snapshots
    await page.goto('/');
    await waitForSettledOverview(page);
    await expect(page).toHaveScreenshot('overview-dark.png', {
      animations: 'disabled',
      maxDiffPixelRatio: 0.01,
      mask: snapshotMasks(page),
    });

    await page.keyboard.press('Control+k');
    const combobox = page.getByRole('combobox');
    await expect(combobox).toBeVisible();
    await combobox.fill('Stage8 Alert');
    await expect(page.getByRole('dialog').getByText('Stage8 Alert: Confirm Corporate Credentials').first()).toBeVisible({
      timeout: 10_000,
    });
    await page.keyboard.press('Escape');
    await expect(combobox).toBeHidden();

    // Switch to Light theme and verify HTML attribute, Axe contrast, and snapshot
    await page.getByRole('group', { name: 'Color theme' }).getByRole('button', { name: 'Light' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await waitForSettledOverview(page);
    await runAxeAndOverflowAudit(page, 'overview-light');
    await expect(page).toHaveScreenshot('overview-light.png', {
      animations: 'disabled',
      maxDiffPixelRatio: 0.01,
      mask: snapshotMasks(page),
    });

    // Restore Dark theme for mobile test consistency
    await page.getByRole('group', { name: 'Color theme' }).getByRole('button', { name: 'Dark' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

    // 5. Reduced-motion media query check
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto(`/investigations/${caseId}/overview`);
    await expect(page.getByText(/Triggered Security Rules/i)).toBeVisible();
    const motionCheck = await page.evaluate(() => {
      const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      const bodyAnim = Number.parseFloat(getComputedStyle(document.body).animationDuration || '0');
      return { reduced, bodyAnim };
    });
    expect(motionCheck.reduced).toBe(true);
    expect(motionCheck.bodyAnim).toBeLessThanOrEqual(0.01);
    await page.emulateMedia({ reducedMotion: 'no-preference' });

    // 6. Phone 390x844 responsive check + touch target + 0px overflow + mobile snapshot
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await waitForSettledOverview(page);
    const navTriggerBox = await page.getByRole('button', { name: 'Open navigation menu' }).boundingBox();
    expect(navTriggerBox).not.toBeNull();
    expect(navTriggerBox!.height).toBeGreaterThanOrEqual(40);
    await runAxeAndOverflowAudit(page, 'overview-mobile-390');
    await expect(page).toHaveScreenshot('overview-mobile-dark.png', {
      animations: 'disabled',
      maxDiffPixelRatio: 0.01,
      mask: snapshotMasks(page),
    });

    await page.goto('/investigations?verdict=suspicious&mailbox=stage8-phish.example');
    await expect(page.getByText('Stage8 Alert: Confirm Corporate Credentials').first()).toBeVisible({ timeout: 10_000 });
    await runAxeAndOverflowAudit(page, 'queue-mobile-390');

    await page.goto(`/investigations/${caseId}/overview`);
    await expect(page.getByText(/Triggered Security Rules/i)).toBeVisible();
    await runAxeAndOverflowAudit(page, 'detail-mobile-390');
  });
});
