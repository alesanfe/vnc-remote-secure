import { expect, test } from '@playwright/test';
import { AxeBuilder } from '@axe-core/playwright';
import { createShareLink, operatorSession, serverInfo } from './helpers';

/** axe-core sweep over the public and admin surfaces. */
test.describe('accessibility', () => {
  test('/share interstitial has no serious violations', async ({
    page,
  }) => {
    const { url } = await createShareLink();
    await page.goto(url);
    await expect(page.locator('#info')).toContainText(
      'te concede acceso');
    const results = await new AxeBuilder({ page }).analyze();
    const serious = results.violations.filter((v) =>
      ['serious', 'critical'].includes(v.impact ?? ''));
    expect(serious).toEqual([]);
  });

  // One fresh browser context per route: on memory-constrained hosts
  // (Pi homelab) a single page accumulating 7 heavy admin views plus
  // the axe-core injection exhausts the renderer and crashes mid-scan,
  // which is indistinguishable from a real a11y failure. Isolating each
  // scan keeps per-renderer memory bounded and failures attributable.
  for (const route of [
    '/admin/',
    '/admin/sessions',
    '/admin/users',
    '/admin/security',
    '/admin/audit',
    '/admin/doctor',
    '/admin/config',
  ]) {
    test(`admin SPA ${route} passes axe`, async ({ browser }) => {
      const op = await operatorSession();
      const ctx = await browser.newContext();
      await ctx.addCookies(
        op.cookies.split('; ').map((kv) => {
          const [name, ...rest] = kv.split('=');
          return { name, value: rest.join('='), url: serverInfo().base };
        }),
      );
      const page = await ctx.newPage();
      await page.goto(`${serverInfo().base}${route}`);
      await expect(page.locator('.sidebar')).toBeVisible();
      const results = await new AxeBuilder({ page }).analyze();
      const serious = results.violations
        .filter((v) => ['serious', 'critical'].includes(v.impact ?? ''))
        .map((v) => `${route}: ${v.id} ${v.nodes.length} nodes`);
      expect(serious).toEqual([]);
      await ctx.close();
    });
  }
});
