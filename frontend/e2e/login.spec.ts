import { expect, test } from '@playwright/test';
import { ADMIN, serverInfo } from './helpers';

// The SPA serves publicly; unauthenticated visitors get the in-app
// login page instead of the browser's Basic-auth prompt. Password
// login goes through POST /api/v1/auth/login and mints vnc_op.

test('unauthenticated /admin shows the login page', async ({
  page,
}) => {
  const { base } = serverInfo();
  await page.goto(`${base}/admin/`);
  await expect(
    page.getByRole('heading', { name: 'Panel del operador' }),
  ).toBeVisible();
});

test('wrong password shows an error, right password enters', async ({
  page,
}) => {
  const { base } = serverInfo();
  await page.goto(`${base}/admin/`);

  await page.getByLabel('Usuario').fill(ADMIN.username);
  const submit = page.getByRole('button', { name: 'Entrar', exact: true });
  await page.getByLabel('Contraseña').fill('wrong-password');
  // The submit button is disabled while React flushes the input
  // state — clicking in that window drops the submission silently
  // (observed flake: no alert ever renders). Wait for the state to
  // settle before clicking, as a real user would.
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(page.getByRole('alert')).toContainText(
    'Credenciales no válidas');

  await page.getByLabel('Contraseña').fill(ADMIN.password);
  await expect(submit).toBeEnabled();
  await submit.click();
  await expect(
    page.getByRole('link', { name: 'Enlaces de acceso' }),
  ).toBeVisible();
});

test('logout returns to the login page', async ({ page }) => {
  const { base } = serverInfo();
  await page.goto(`${base}/admin/`);
  await page.getByLabel('Usuario').fill(ADMIN.username);
  await page.getByLabel('Contraseña').fill(ADMIN.password);
  const enter = page.getByRole('button', { name: 'Entrar', exact: true });
  await expect(enter).toBeEnabled();
  await enter.click();
  await expect(
    page.getByRole('button', { name: 'Cerrar sesión' }),
  ).toBeVisible();

  await page.getByRole('button', { name: 'Cerrar sesión' }).click();
  await expect(
    page.getByRole('heading', { name: 'Panel del operador' }),
  ).toBeVisible();
});
