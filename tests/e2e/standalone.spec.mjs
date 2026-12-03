import { test, expect } from '@playwright/test';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

// The single-file build must work when opened straight from disk, with no network at all.
test('dist/secondlook.html works offline from a file:// URL', async ({ page }) => {
  const problems = [];
  page.on('pageerror', (e) => problems.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') problems.push(m.text()); });
  const requests = [];
  page.on('request', (r) => { if (!r.url().startsWith('file:') && !r.url().startsWith('data:') && !r.url().startsWith('blob:')) requests.push(r.url()); });
  await page.goto(pathToFileURL(resolve('dist/secondlook.html')).href);
  await expect(page.locator('body')).toHaveAttribute('data-ready', 'true');
  await expect(page.locator('#verdict-title')).toHaveText('Stop and verify first');
  await page.locator('#sample').selectOption('paypal-email');
  await page.locator('#tab-links').click();
  await expect(page.locator('dd.owner')).toContainText('xn--pypal-4ve.com');
  await page.locator('#tab-report').click();
  await expect(page.locator('#report')).toHaveValue(/SECONDLOOK REPORT/);
  await expect(page.locator('.brand img')).toHaveJSProperty('complete', true);
  expect(await page.locator('.brand img').evaluate((img) => img.naturalWidth)).toBeGreaterThan(0);
  const csp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
  expect(csp).toContain("connect-src 'none'");
  expect(csp).toContain("default-src 'none'");
  expect(problems).toEqual([]);
  expect(requests).toEqual([]);
});
