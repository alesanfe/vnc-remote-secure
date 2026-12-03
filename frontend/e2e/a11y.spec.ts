import { expect, test } from '@playwright/test';
import { AxeBuilder } from '@axe-core/playwright';
import { ADMIN, createShareLink, operatorSession, serverInfo } from './helpers';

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

  // Keyboard operability (WCAG 2.1.1 keyboard, 2.4.3 focus order,
  // 2.4.7 focus visible) — axe cannot verify these: they need real
  // key presses against the interactive flow.
  test('login page is fully operable by keyboard', async ({ page }) => {
    await page.goto(`${serverInfo().base}/admin/`);
    const user = page.getByLabel('Usuario');
    const pass = page.getByLabel('Contraseña');
    const submit = page.getByRole('button', { name: 'Entrar', exact: true });
    await expect(user).toBeVisible();

    // Realistic keyboard flow — the submit button is deliberately
    // disabled until both fields hold input, so tabbing onto it is
    // only possible after typing. That dynamic enablement is part of
    // what this test exercises.
    await user.focus();
    await page.keyboard.type(ADMIN.username);
    await page.keyboard.press('Tab');
    await expect(pass).toBeFocused();
    await page.keyboard.type('wrong-password');
    await page.keyboard.press('Tab');
    await expect(submit).toBeEnabled();
    await expect(submit).toBeFocused();

    // The focused control exposes a visible indicator — either the
    // browser focus ring (outline) or an app-level box-shadow.
    const indicator = await submit.evaluate((el) => {
      const cs = getComputedStyle(el);
      return `${cs.outlineStyle}:${cs.outlineWidth}:${cs.boxShadow}`;
    });
    expect(indicator).not.toBe('none:0px:none');

    // Enter on the focused button submits — the error alert proves
    // the round trip happened with zero mouse interaction.
    await page.keyboard.press('Enter');
    await expect(page.getByRole('alert')).toContainText(
      'Credenciales no válidas');
  });
});
