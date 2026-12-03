import { defineConfig } from '@playwright/test';

/**
 * E2E against the real Python landing service. The global setup
 * spawns it on a random loopback port with an isolated run dir;
 * tests read the coordinates from e2e/.server-info.json.
 */
export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  // Resource-constrained hosts (Pi homelab under load): retries absorb
  // environmental flakes — renderer OOM kills under memory-pressure
  // spikes and slow-server assertion timeouts. Deterministic failures
  // still fail on every retry, and playwright reports recovered flakes
  // as "flaky" in the summary, so nothing is hidden.
  retries: 2,
  // Assertions default to 5 s, which a loaded Pi cannot always meet —
  // the server shares CPU with the whole homelab service stack.
  expect: { timeout: 10_000 },
  workers: 1, // shared server + shared-state backend: keep serial
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    // Specs assert Spanish copy — pin the browser locale so
    // navigator.language detection is deterministic on any host.
    locale: 'es-ES',
    screenshot: 'only-on-failure',
    trace: 'on-first-retry',
    launchOptions: {
      args: [
        // Memory-constrained hosts (Pi homelab runs ~6 GB of services):
        // cap the V8 heap per renderer and keep chromium lean — an
        // uncapped renderer under memory pressure is killed mid-test
        // ("Target crashed"), which is indistinguishable from an app
        // failure. --no-zygote/--single-process are deliberately NOT
        // used: they trade memory for stability in the wrong direction.
        '--js-flags=--max-old-space-size=512',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--disable-extensions',
        '--disable-background-networking',
        '--mute-audio',
      ],
    },
  },
  globalSetup: './e2e/global-setup.ts',
  globalTeardown: './e2e/global-teardown.ts',
  // Browser matrix (ISO 25010 compatibility): chromium runs the full
  // suite; firefox/webkit run the core smoke specs (session security,
  // login, public surfaces, share flow) — tripling the full 108-test
  // suite on a serial worker would cost 30-45 min for marginal gain,
  // while the smoke subset still catches engine-specific breakage in
  // cookies, CSRF, rendering and the share contract.
  projects: [
    { name: 'chromium', use: { browserName: 'chromium' } },
    {
      name: 'firefox',
      use: { browserName: 'firefox' },
      testMatch: ['session.spec.ts', 'login.spec.ts', 'public-pages.spec.ts', 'share.spec.ts'],
    },
    {
      name: 'webkit',
      use: { browserName: 'webkit' },
      testMatch: ['session.spec.ts', 'login.spec.ts', 'public-pages.spec.ts', 'share.spec.ts'],
    },
  ],
});
