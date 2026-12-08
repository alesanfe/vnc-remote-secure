import { expect, test } from '@playwright/test';
import { ADMIN, serverInfo } from './helpers';

// UX-001 — the first-run checklist must render on the operator
// overview with live statuses (never a static decoration).

test('overview shows the setup checklist with live statuses', async ({
  page,
}) => {
  const { base } = serverInfo();
  await page.goto(`${base}/admin/`);
  await page.getByLabel('Usuario').fill(ADMIN.username);
  await page.getByLabel('Contraseña').fill(ADMIN.password);
  const enter = page.getByRole('button', { name: 'Entrar', exact: true });
  await expect(enter).toBeEnabled();
  await enter.click();

  const checklist = page.getByTestId('setup-checklist');
  await expect(checklist).toBeVisible();
  // Every item renders a live status badge — ✓, ! or … while loading;
  // after the queries settle none may stay indeterminate forever, but
  // the badge itself must always exist.
  await expect(checklist.locator('li .badge')).toHaveCount(5);
  await expect(checklist).toContainText(
    /servicios|services/i,
  );
});

test('setup checklist can be hidden via the customize panel', async ({
  page,
}) => {
  const { base } = serverInfo();
  await page.goto(`${base}/admin/`);
  await page.getByLabel('Usuario').fill(ADMIN.username);
  await page.getByLabel('Contraseña').fill(ADMIN.password);
  const enter = page.getByRole('button', { name: 'Entrar', exact: true });
  await expect(enter).toBeEnabled();
  await enter.click();

  await page.locator('summary', { hasText: 'Personalizar panel' }).click();
  await page
    .getByLabel('Lista de puesta en marcha')
    .uncheck();
  await expect(page.getByTestId('setup-checklist')).toBeHidden();
});
