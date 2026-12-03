import { expect, test, type Browser } from '@playwright/test';
import { ADMIN, operatorSession, serverInfo } from './helpers';

/**
 * WebAuthn passkey ceremonies end to end — registration (behind the
 * step-up gate) and authentication — driven against a CDP virtual
 * authenticator, so the test exercises the real server-side ceremony
 * verification, not a mock. Chromium-only: the virtual authenticator
 * is a DevTools-protocol feature (the firefox/webkit matrix projects
 * do not include this file).
 */

/** Attach a virtual platform authenticator to the page. */
async function virtualAuthenticator(
  browser: Browser,
  cookies: string,
) {
  const ctx = await browser.newContext();
  await ctx.addCookies(
    cookies.split('; ').map((kv) => {
      const [name, ...rest] = kv.split('=');
      return {
        name,
        value: rest.join('='),
        url: serverInfo().base.replace('127.0.0.1', 'localhost'),
      };
    }),
  );
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { ctx, page };
}

test('passkey registration behind step-up + passkey login', async ({
  browser,
}) => {
  // Chrome flatly rejects IP addresses as WebAuthn RP ids ('invalid
  // domain') — the ceremony must run on a domain-like host. localhost
  // resolves to the same loopback the server listens on, is a secure
  // context, and is the server's configured rp id. The session cookies
  // and step-up grant are server-side state bound to the session id,
  // not to the origin, so the API-level operatorSession (minted on
  // 127.0.0.1) ports cleanly once the cookies are re-planted below.
  const base = serverInfo().base.replace('127.0.0.1', 'localhost');
  const op = await operatorSession();

  // Step-up first — registration is a gated high-risk operation.
  const su = await op.post('step-up', { password: ADMIN.password });
  expect(su.status()).toBe(200);

  const { ctx, page } = await virtualAuthenticator(browser, op.cookies);
  // Registration must work even before navigating anywhere — the
  // ceremony runs against the API directly from the page context.
  await page.goto(`${base}/admin/`);

  const registered = await page.evaluate(
    async ({ base, cookies, csrf }) => {
      const b64d = (s: string): ArrayBuffer => {
        const pad = '='.repeat((4 - (s.length % 4)) % 4);
        const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
        const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
        return buf.buffer;
      };
      const b64e = (buf: ArrayBuffer): string => {
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (const b of bytes) bin += String.fromCharCode(b);
        return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_')
          .replace(/=+$/, '');
      };
      // Mirror of the app's webauthn.ts decodeOptions: only the
      // binary fields are converted, everything else passes through.
      const decode = (opts: Record<string, unknown>): Record<string, unknown> => {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(opts)) {
          if (typeof v === 'string' && (k === 'challenge' || k === 'id')) {
            out[k] = b64d(v);
          } else if (k === 'user' && v && typeof v === 'object') {
            out[k] = { ...(v as object), id: b64d((v as { id: string }).id) };
          } else if (
            (k === 'excludeCredentials' || k === 'allowCredentials') &&
            Array.isArray(v)
          ) {
            out[k] = v.map((c) =>
              c && typeof c === 'object'
                ? { ...(c as object), id: b64d((c as { id: string }).id) }
                : c);
          } else {
            out[k] = v;
          }
        }
        return out;
      };
      const serialize = (cred: PublicKeyCredential) => {
        const resp = cred.response as AuthenticatorAttestationResponse & {
          authenticatorData?: ArrayBuffer;
          signature?: ArrayBuffer;
          userHandle?: ArrayBuffer | null;
        };
        return {
          id: cred.id,
          rawId: b64e(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: b64e(resp.clientDataJSON),
            ...(resp.attestationObject
              ? { attestationObject: b64e(resp.attestationObject) }
              : {}),
            ...(resp.authenticatorData
              ? { authenticatorData: b64e(resp.authenticatorData) }
              : {}),
            ...(resp.signature ? { signature: b64e(resp.signature) } : {}),
            ...(resp.userHandle ? { userHandle: b64e(resp.userHandle) } : {}),
          },
          clientExtensionResults: cred.getClientExtensionResults(),
        };
      };

      const headers = {
        Cookie: cookies,
        'X-CSRF-Token': csrf,
        'Content-Type': 'application/json',
      };
      const begin = await fetch(
        `${base}/api/v1/operators/admin/passkeys/register/begin`,
        { method: 'POST', headers, body: '{}' },
      );
      if (!begin.ok) {
        return { stage: 'begin', status: begin.status, body: await begin.text() };
      }
      const beginJson = await begin.json();
      const rawOptions = (beginJson.data?.options ?? {}) as
        Record<string, unknown>;
      const options = decode(rawOptions);
      const credential = (await navigator.credentials.create({
        publicKey: options as unknown as PublicKeyCredentialCreationOptions,
      })) as PublicKeyCredential | null;
      if (!credential) return { stage: 'create-null', status: 0, body: 'null credential' };
      const complete = await fetch(
        `${base}/api/v1/operators/admin/passkeys/register/complete`,
        { method: 'POST', headers,
          body: JSON.stringify({ credential: serialize(credential), name: 'e2e virtual key' }) },
      );
      return { stage: 'complete', status: complete.status, body: await complete.text() };
    },
    { base, cookies: op.cookies, csrf: op.token },
  );
  expect(registered.status, JSON.stringify(registered)).toBeLessThan(300);

  // Login ceremony in the SAME context: the virtual authenticator is
  // bound to it (CDP sessions die with their context), and the
  // resident credential only exists there. Clearing cookies simulates
  // the logged-out operator returning to the gate.
  await ctx.clearCookies();
  await page.goto(`${base}/admin/`);
  await expect(
    page.getByRole('heading', { name: 'Panel del operador' }),
  ).toBeVisible();
  await page.getByLabel('Usuario').fill(ADMIN.username);
  const passkeyBtn = page.getByRole('button', { name: /passkey/i });
  await expect(passkeyBtn).toBeEnabled();
  await passkeyBtn.click();
  // The virtual authenticator answers the ceremony automatically —
  // success means landing inside the shell.
  await expect(page.locator('.sidebar')).toBeVisible({ timeout: 15_000 });
  await ctx.close();
});
