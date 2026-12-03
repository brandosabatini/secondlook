import { test, expect } from '@playwright/test';

test('works on a phone without sideways scrolling', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('body')).toHaveAttribute('data-ready', 'true');
  await expect(page.locator('#verdict-title')).toHaveText('Stop and verify first');
  for (const sample of ['paypal-email', 'hi-mum']) {
    await page.locator('#sample').selectOption(sample);
    for (const tab of ['why', 'links', 'todo', 'report']) {
      await page.locator(`#tab-${tab}`).click();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `${sample}/${tab}`).toBeLessThanOrEqual(0);
    }
  }
});
