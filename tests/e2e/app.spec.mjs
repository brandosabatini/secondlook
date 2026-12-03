import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { SAMPLES } from '../../src/core/samples.js';
import { LEVELS } from '../../src/core/analyze.js';

test.beforeEach(async ({ page }) => {
  page.on('pageerror', (e) => { throw e; });
  await page.goto('/');
  await expect(page.locator('body')).toHaveAttribute('data-ready', 'true');
});

test('first example: a parcel-fee scam is explained', async ({ page }) => {
  await expect(page.locator('#verdict-title')).toHaveText('Stop and verify first');
  await expect(page.locator('#verdict-playbook')).toContainText('Parcel fee scam');
  await expect(page.locator('#panel-why')).toContainText('How the "Parcel fee scam" scam works');
  await expect(page.locator('.signal[open] h4')).toHaveText('Pretends to be DHL');
  await expect(page.locator('.message-view mark.strong')).toHaveText('https://dhl-redelivery-uk.top/pay?id=48213');
  await expect(page.locator('#status')).toContainText('nothing was opened or sent');
});

test('every example shows its documented level', async ({ page }) => {
  for (const s of SAMPLES) {
    await page.locator('#sample').selectOption(s.id);
    await expect(page.locator('#verdict-title'), s.id).toHaveText(LEVELS[s.expect.level].title);
    await expect(page.locator('#verdict')).toHaveAttribute('data-level', s.expect.level);
  }
});

test('a wrong warning can be dismissed and restored', async ({ page }) => {
  await page.locator('#sample').selectOption('es-code');
  await expect(page.locator('#verdict-title')).toHaveText('Stop and verify first');
  await expect(page.locator('.signal[open] h4')).toHaveText('Asks you to pass on a code'); // strongest sign opens first
  await page.locator('.signal', { hasText: 'Asks you to pass on a code' }).getByRole('button', { name: 'I know this is expected' }).click();
  await expect(page.locator('#verdict-title')).toHaveText('No clear warning signs');
  await expect(page.locator('#announcer')).toContainText('marked as expected');
  await page.getByRole('button', { name: 'Undo' }).click();
  await expect(page.locator('#verdict-title')).toHaveText('Stop and verify first');
});

test('links tab reveals the real owner of a disguised link', async ({ page }) => {
  await page.locator('#sample').selectOption('paypal-email');
  await page.locator('#tab-links').click();
  const card = page.locator('.link-card');
  await expect(card).toHaveCount(1);
  await expect(card.locator('dd.owner')).toContainText('xn--pypal-4ve.com');
  await expect(card).toContainText('https://www.paypal.com/signin');
  await expect(card.locator('mark.strong')).toHaveText('а'); // the Cyrillic letter
  await expect(card).toContainText('The link text lies about where it goes');
  await expect(page.locator('a[href*="pypal"], a[href*="paypal"]')).toHaveCount(0);
});

test('genuine messages get honest reassurance, not a promise', async ({ page }) => {
  await page.locator('#sample').selectOption('github');
  await expect(page.locator('#verdict-title')).toHaveText('No clear warning signs');
  await expect(page.locator('#uncertainty')).toContainText('not proof it is safe');
  await expect(page.locator('ul.good')).toContainText('real GitHub website');
  await page.locator('#tab-links').click();
  await expect(page.locator('.badge.good')).toHaveText('official GitHub site');
});

test('what-to-do gives tailored steps and recovery help', async ({ page }) => {
  await page.locator('#sample').selectOption('hi-mum');
  await page.locator('#tab-todo').click();
  await expect(page.locator('.steps li').first()).toContainText('Pause');
  await expect(page.locator('.steps')).toContainText('Call the number you already have');
  await expect(page.locator('details.already')).toHaveAttribute('open', '');
});

test('report is defanged, masked by default, and can be unmasked', async ({ page }) => {
  await page.locator('#sample').selectOption('paypal-email');
  await page.locator('#tab-report').click();
  const report = page.locator('#report');
  await expect(report).toHaveValue(/hxxp:\/\/xn--pypal-4ve\[\.\]com/);
  await expect(report).not.toHaveValue(/case-review-4471@proton\.me/);
  await page.locator('#redact').uncheck();
  await expect(report).toHaveValue(/case-review-4471@proton\.me/);
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download .txt' }).click();
  expect((await download).suggestedFilename()).toBe('secondlook-report.txt');
});

test('opens an .eml file locally', async ({ page }) => {
  await page.locator('#file-input').setInputFiles('examples/ceo-gift-cards.eml');
  await expect(page.locator('#verdict-playbook')).toContainText('Boss or invoice fraud');
  await expect(page.locator('#sample-desc')).toContainText('It was not uploaded');
  await expect(page.locator('#status')).toContainText('Email with headers');
});

test('typing your own message updates the result, and Clear resets', async ({ page }) => {
  await page.locator('#msg').fill('Hi, are we still meeting at 6?');
  await expect(page.locator('#verdict-title')).toHaveText('No clear warning signs');
  await page.locator('#msg').fill('Hi Mum, this is my new number. Can you send £300 today?');
  await expect(page.locator('#verdict-title')).toHaveText('Stop and verify first');
  await page.getByRole('button', { name: 'Clear' }).click();
  await expect(page.locator('#verdict-title')).toHaveText('Paste a message to begin');
});

test('hostile HTML in an email is shown as text and never runs', async ({ page }) => {
  let dialogs = 0;
  page.on('dialog', (d) => { dialogs++; d.dismiss(); });
  const evil = 'From: x@evil.example\nSubject: <img src=x onerror=alert(1)>\nContent-Type: text/html\n\n<script>alert(2)</script><p>Hi <img src=x onerror=alert(3)><a href="javascript:alert(4)">https://bank.example</a></p><svg onload=alert(5)>';
  await page.locator('#msg').fill(evil);
  await expect(page.locator('#verdict')).toHaveAttribute('data-level', 'high');
  await page.locator('#tab-links').click();
  await expect(page.locator('.link-card')).toContainText('Link runs code instead of opening a page');
  await page.locator('#tab-why').click();
  await expect(page.locator('.message-view')).toContainText('<img src=x onerror=alert(1)>');
  expect(await page.locator('#results img, #results script, #results svg[onload]').count()).toBe(0);
  expect(dialogs).toBe(0);
});

test('tabs work with the keyboard', async ({ page }) => {
  await page.locator('#tab-why').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#tab-links')).toBeFocused();
  await expect(page.locator('#panel-links')).toBeVisible();
  await page.keyboard.press('End');
  await expect(page.locator('#tab-report')).toHaveAttribute('aria-selected', 'true');
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#tab-why')).toHaveAttribute('aria-selected', 'true');
});

test('makes no network requests besides its own files', async ({ page }) => {
  const outside = [];
  page.on('request', (r) => { if (!r.url().startsWith('http://127.0.0.1')) outside.push(r.url()); });
  for (const s of SAMPLES) await page.locator('#sample').selectOption(s.id);
  await page.locator('#tab-links').click();
  expect(outside).toEqual([]);
});

for (const scheme of ['light', 'dark']) {
  test(`no accessibility violations (${scheme})`, async ({ page }) => {
    if (scheme === 'dark') await page.locator('#theme-toggle').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', scheme);
    for (const sample of ['paypal-email', 'github']) {
      await page.locator('#sample').selectOption(sample);
      for (const tab of ['why', 'links', 'todo', 'report']) {
        await page.locator(`#tab-${tab}`).click();
        const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
        expect(violations.map((v) => `${sample}/${tab}: ${v.id} ${v.nodes.map((n) => n.target).join(' ')}`)).toEqual([]);
      }
    }
  });
}
