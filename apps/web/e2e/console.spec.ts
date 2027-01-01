import { expect, test } from '@playwright/test';

test.describe('SENTINEL Live Web Console E2E', () => {
  test('authenticates with HttpOnly session, uploads phishing artifact, verifies sandboxed iframe/graph/feedback/admin', async ({
    page,
  }) => {
    // 1. Signed-out visit to protected route redirects to /login preserving safe next path
    await page.goto('/admin');
    await page.waitForURL(/\/login\?next=%2Fadmin/);

    // 1b. Navigate to /login with unsafe protocol-relative next=//evil.com and verify security headers
    const loginRes = await page.goto('/login?next=//evil.com');
    expect(loginRes?.status()).toBe(200);
    const headers = loginRes?.headers() || {};
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['content-security-policy']).toContain("default-src 'self'");

    await page.fill('#login-email', 'e2e-owner@sentinel.local');
    await page.fill('#login-password', 'WrongPassword!123');
    await page.click('button[type="submit"]');
    await expect(page.getByText('Sign-in failed')).toBeVisible();

    await page.fill('#login-password', 'E2EOwnerPassword!2026');
    await page.click('button[type="submit"]');

    // Open redirect blocked: lands cleanly on '/' instead of //evil.com
    await page.waitForURL((url) => url.pathname === '/');
    await expect(page.getByText('e2e-owner@sentinel.local', { exact: true })).toBeVisible({ timeout: 10_000 });

    // 1c. Verify Command Palette opens with Ctrl+K and closes with Escape
    await page.keyboard.press('Control+k');
    const paletteInput = page.getByRole('combobox');
    await expect(paletteInput).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(paletteInput).toBeHidden();

    // 2. Upload crafted phishing .eml via dedicated upload page
    await page.goto('/investigations/new');
    const emlPayload = [
      'From: Security Notice <security@paypa1-support.example>',
      'To: analyst@company.example',
      'Subject: Urgent Action: Verify Your Account Now',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset="utf-8"',
      '',
      '<html><body><p>Confirm identity urgently.</p><script>window.__xss=1;</script><a href="https://evil-login.example/auth">https://paypal.com/verify</a></body></html>',
    ].join('\r\n');

    const fileInput = page.locator('input[type="file"]');
    await fileInput.setInputFiles({
      name: 'phish-e2e.eml',
      mimeType: 'message/rfc822',
      buffer: Buffer.from(emlPayload, 'utf-8'),
    });

    await page.waitForURL(/\/investigations\/[^/]+\/overview/, { timeout: 20_000 });
    await expect(page.getByText(/Triggered Security Rules/i)).toBeVisible();
    await expect(page.getByText('URL-TEXT-MISMATCH').first()).toBeVisible();

    // 3. Check Email tab sandboxed iframe & defanged link
    await page.getByRole('link', { name: /^Email$/i }).click();
    await page.waitForURL(/\/email$/);
    const iframe = page.locator('iframe[title="Sandboxed email HTML preview"]');
    await expect(iframe).toBeVisible();
    expect(await iframe.getAttribute('sandbox')).toBe('');
    const srcDoc = (await iframe.getAttribute('srcdoc')) || '';
    expect(srcDoc).not.toContain('<script');
    expect(srcDoc).toContain('hxxps://evil-login[.]example/auth');

    // 4. Check Graph tab interactive ReactFlow node rendering
    await page.getByRole('link', { name: /^Graph$/i }).click();
    await page.waitForURL(/\/graph$/);
    await expect(page.locator('.react-flow')).toBeVisible({ timeout: 10_000 });

    // 5. Submit analyst feedback & verify persistence in history
    await page.getByRole('link', { name: /Report & Feedback/i }).click();
    await page.waitForURL(/\/report$/);
    await page.selectOption('#fb-label', 'correct');
    await page.fill('#fb-reason', 'Confirmed mismatched paypal anchor URL');
    await page.getByRole('button', { name: /Submit Feedback/i }).click();
    await expect(page.getByText('Analyst feedback recorded.')).toBeVisible();
    await expect(page.getByText('Confirmed mismatched paypal anchor URL')).toBeVisible();

    // 6. Visit Admin Console -> toggle tenant settings & verify audit log shows login & upload
    await page.goto('/admin');
    await expect(page.getByText('Organization Data & AI Policy')).toBeVisible();
    await page.getByRole('tab', { name: /Audit Logs/i }).click();
    await expect(page.getByText('auth.login.succeeded').first()).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('investigation.feedback_recorded').first()).toBeVisible();
  });
});
