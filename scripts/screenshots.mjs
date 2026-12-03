// Regenerates every image in docs/screenshots from the real app.
// Usage: npm run screenshots   (set CHROME_PATH to use a system Chrome)
import { mkdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { chromium } from '@playwright/test';
import { startServer } from './serve.mjs';

const OUT = 'docs/screenshots';
const server = await startServer(4190);
const base = 'http://127.0.0.1:4190';
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || undefined });
await mkdir(OUT, { recursive: true });

async function open(sample, opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: 'light', bypassCSP: true, ...opts });
  const page = await ctx.newPage();
  await page.goto(base);
  await page.waitForSelector('body[data-ready="true"]');
  await page.addStyleTag({ content: '*{caret-color:transparent!important}' });
  if (sample) await page.locator('#sample').selectOption(sample);
  return page;
}
const shot = (page, name) => page.screenshot({ path: `${OUT}/${name}.png` });
const scrollTo = (page, selector) => page.locator(selector).first().evaluate((el) => window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - 12));

// 1. A parcel-fee text, explained.
let page = await open('parcel');
await shot(page, '01-parcel-text');

// 2. Link X-ray: the disguised PayPal link.
await page.locator('#sample').selectOption('paypal-email');
await page.locator('#tab-links').click();
await shot(page, '02-link-xray');

// 3. Sender and attachment checks of the same raw email.
await page.locator('#tab-why').click();
await page.locator('.signal', { hasText: "own security check failed" }).locator('summary').click();
{
  // Crop to the results column, from the sender section to the end of the attachment section.
  await page.evaluate(() => window.scrollTo(0, 0));
  const panel = await page.locator('#results').boundingBox();
  const top = await page.locator('h3.section', { hasText: 'About the sender' }).boundingBox();
  const end = await page.locator('h3.section', { hasText: 'The message, with what' }).boundingBox();
  await page.screenshot({ path: `${OUT}/03-sender-checks.png`, fullPage: true, clip: { x: panel.x, y: top.y - 16, width: panel.width, height: end.y - top.y + 4 } });
}
await page.context().close();

// 4. "Hi Mum": tailored next steps.
page = await open('hi-mum');
await page.locator('#tab-todo').click();
await shot(page, '04-what-to-do');
await page.context().close();

// 5. A genuine email: honest reassurance with its limits.
page = await open('github');
await shot(page, '05-genuine-email');
await page.context().close();

// 6. Report for IT, defanged and masked.
page = await open('ceo-gift-cards');
await page.locator('#tab-report').click();
await shot(page, '06-report');
await page.context().close();

// 7. Spanish code-theft message in dark mode, with a warning dismissed.
page = await open('es-code', { colorScheme: 'dark' });
await page.locator('.signal', { hasText: 'Rushes you' }).getByRole('button', { name: 'I know this is expected' }).click().catch(async () => {
  await page.locator('.signal', { hasText: 'Rushes you' }).locator('summary').click();
  await page.locator('.signal', { hasText: 'Rushes you' }).getByRole('button', { name: 'I know this is expected' }).click();
});
await shot(page, '07-dark-spanish');
await page.context().close();

// 8. Phone.
page = await open('it-account', { viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true });
await scrollTo(page, '#results');
await shot(page, '08-mobile');
await page.context().close();

// 9. CLI output rendered as a terminal.
const cli = spawnSync(process.execPath, ['bin/secondlook.mjs', 'examples/paypal-email.eml', 'examples/github.eml'], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } }).stdout.replace(/^\n/, '');
const ctx = await browser.newContext({ viewport: { width: 1440, height: 640 }, deviceScaleFactor: 2 });
page = await ctx.newPage();
await page.setContent('<body style="margin:0;background:#0d1224;padding:28px;font:14.5px/1.6 ui-monospace,Menlo,Consolas,monospace;color:#dfe7f7"><div style="color:#7ee2b8">$ npx secondlook examples/paypal-email.eml examples/github.eml</div><pre id="o" style="margin:0;white-space:pre-wrap"></pre><div style="color:#7ee2b8">$ echo $?  <span style="color:#ff8a94">2</span>  <span style="color:#93a0bd"># 0 = no clear signs, 1 = careful, 2 = stop and verify: ready for helpdesk triage scripts</span></div></body>');
await page.locator('#o').evaluate((el, text) => { el.textContent = text; }, cli);
await shot(page, '09-cli');
await ctx.close();

// 0. Devpost thumbnail / cover (3:2).
page = await (await browser.newContext({ viewport: { width: 1200, height: 800 }, deviceScaleFactor: 1.5 })).newPage();
await page.goto(`${base}/docs/cover.html`);
await page.waitForLoadState('networkidle');
await shot(page, '00-cover');

await browser.close();
server.close();
console.log('Screenshots written to', OUT);
