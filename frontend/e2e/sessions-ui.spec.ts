import { expect, test, type Browser } from '@playwright/test';
import {
  createShareLink,
  operatorSession,
  serverInfo,
} from './helpers';

/** Open the admin SPA in a browser context holding the operator
    cookies (vnc_op + vnc_csrf). */
async function adminPage(browser: Browser) {
  const op = await operatorSession();
  const ctx = await browser.newContext();
  await ctx.addCookies(
    op.cookies.split('; ').map((kv) => {
      const [name, ...rest] = kv.split('=');
      return { name, value: rest.join('='), url: serverInfo().base };
    }),
  );
  // Shrink the 10 s revoke-undo window for the whole spec: the
  // production window exists for human reaction time, and paying it
  // here costs 10+ s of wall-clock per test — the dominant duration
  // and timing-flake factor of this suite. The override is a
  // test-only knob read once by Sessions.tsx.
  await ctx.addInitScript(() => {
    (window as unknown as { __VRS_UNDO_WINDOW_MS__: number })
      .__VRS_UNDO_WINDOW_MS__ = 400;
  });
  const page = await ctx.newPage();
  return { ctx, page, op };
}

test.describe('session center UI', () => {
  test('create → active list → revoke → revoked tab', async ({
    browser,
  }) => {
    const { tokenId } = await createShareLink();
    const ref = tokenId.slice(0, 8);
    const { ctx, page } = await adminPage(browser);
    await page.goto(`${serverInfo().base}/admin/sessions`);

    // The session shows under Activas with its redacted reference.
    // Other specs may hold live links — assert on OUR row.
    const row = page.locator('tr', { hasText: ref });
    await expect(row).toBeVisible();
    await row.getByRole('button', { name: 'Revocar' }).click();
    const dialog = page.getByRole('alertdialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Revocar' }).click();
    // Revoke carries a 10 s undo window before the call lands.
    await expect(row).not.toBeVisible({ timeout: 20_000 });

    // The history tab lists it with the revoked badge. The revoke
    // only lands after the 10 s undo window, so give the assert
    // more than the default 5 s (the history list also refetches
    // on a 15 s interval under load).
    await page.getByRole('tab', { name: 'Historial' }).click();
    await expect(
      page.locator('tr', { hasText: ref }),
    ).toContainText('revocada', { timeout: 60_000 });
    await ctx.close();
  });

  test('bulk-select revokes only the checked sessions', async ({
    browser,
  }) => {
    const a = await createShareLink();
    const b = await createShareLink();
    const refA = a.tokenId.slice(0, 8);
    const refB = b.tokenId.slice(0, 8);
    const { ctx, page } = await adminPage(browser);
    await page.goto(`${serverInfo().base}/admin/sessions`);
    const rowA = page.locator('tr', { hasText: refA });
    const rowB = page.locator('tr', { hasText: refB });
    await expect(rowA).toBeVisible();
    await expect(rowB).toBeVisible();

    // Check only A — the bulk action reports the live count.
    await rowA.getByRole('checkbox').click();
    const bulk = page.getByRole('button', {
      name: /Revocar seleccionadas/,
    });
    await expect(bulk).toHaveText(/\(1\)/);
    await bulk.click();
    const dialog = page.getByRole('alertdialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Revocar' }).click();

    // Same 10 s undo window as a single revoke: A disappears once
    // the call lands while B stays active.
    await expect(rowA).not.toBeVisible({ timeout: 20_000 });
    await expect(rowB).toBeVisible();
    await ctx.close();
  });

  test('revoke-all requires the typed confirmation', async ({
    browser,
  }) => {
    const { tokenId } = await createShareLink();
    const ref = tokenId.slice(0, 8);
    const { ctx, page } = await adminPage(browser);
    await page.goto(`${serverInfo().base}/admin/sessions`);
    await expect(
      page.locator('tr', { hasText: ref }),
    ).toBeVisible();
    await page.getByRole('button', { name: 'Cerrar todo' }).click();
    const dialog = page.getByRole('alertdialog');
    await expect(dialog).toBeVisible();
    // Confirm stays disabled until the exact text is typed.
    const confirm = dialog.getByRole('button', {
      name: 'Cerrar todo',
    });
    await expect(confirm).toBeDisabled();
    await dialog.getByRole('textbox').fill('CERRAR TODO');
    await expect(confirm).toBeEnabled();
    await confirm.click();
    // A fresh session satisfies step-up; our row disappears.
    await expect(
      page.locator('tr', { hasText: ref }),
    ).not.toBeVisible();
    await ctx.close();
  });
});
