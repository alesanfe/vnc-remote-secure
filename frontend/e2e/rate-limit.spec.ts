import { expect, test } from '@playwright/test';
import { ADMIN, serverInfo } from './helpers';

/**
 * Brute-force lockout, exercised end to end (OWASP WSTG-ATHN-03).
 *
 * The control under test is deliberately invisible at the status-code
 * level — a locked-out login returns the same 401 as a wrong password
 * (anti-enumeration). It is however observable behaviourally: once the
 * budget is spent, even the CORRECT password is rejected, and after
 * the lockout expires it succeeds again. The global setup shrinks the
 * lockout constants (3 attempts, 2 s lockout, no escalation) so this
 * runs in seconds and never poisons sibling tests.
 */
test.describe('auth rate limiting', () => {
  test('failed logins lock out even the correct password, then recover', async ({
    request,
  }) => {
    const base = serverInfo().base;
    const login = (password: string) =>
      request.post(`${base}/api/v1/auth/login`, {
        data: { username: ADMIN.username, password },
      });

    // Spend the budget: AUTH_MAX_ATTEMPTS=3 consecutive failures.
    for (let i = 0; i < 3; i += 1) {
      const bad = await login(`wrong-${i}`);
      expect(bad.status()).toBe(401);
    }

    // Locked: the CORRECT password now fails with the same opaque 401.
    const locked = await login(ADMIN.password);
    expect(locked.status()).toBe(401);

    // Recovery: after the 2 s test lockout the right password must
    // enter again — and a success resets the failure budget.
    await expect
      .poll(
        async () => (await login(ADMIN.password)).status(),
        // generous ceiling: the lockout is 2 s, the poll interval
        // absorbs scheduling jitter on loaded hosts.
        { timeout: 10_000, intervals: [500, 1_000, 1_500] },
      )
      .toBe(200);
  });
});
