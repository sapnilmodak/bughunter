import { defineConfig, devices } from '@playwright/test';

/**
 * E2E auth bypass: webServer.env.NEXT_PUBLIC_E2E_AUTH_BYPASS=true lets
 * frontend/middleware.ts skip the httpOnly access_token redirect so smoke
 * and module specs can hit dashboard routes with mocked APIs.
 * Never set this for production builds.
 */
export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  expect: { timeout: 5_000 },
  use: {
    baseURL: process.env.PLAYWRIGHT_BASE_URL || 'http://127.0.0.1:3010',
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: {
    command: 'npx next dev --webpack --hostname 127.0.0.1 -p 3010',
    url: 'http://127.0.0.1:3010',
    reuseExistingServer: true,
    timeout: 120_000,
    env: {
      NEXT_PUBLIC_E2E_AUTH_BYPASS: 'true',
    },
  },
});
