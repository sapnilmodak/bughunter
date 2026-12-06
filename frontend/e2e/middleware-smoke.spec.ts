import { test, expect } from '@playwright/test';

/**
 * Auth middleware smoke.
 *
 * Default Playwright webServer sets NEXT_PUBLIC_E2E_AUTH_BYPASS=true
 * (see playwright.config.ts), so dashboard routes are reachable without a
 * cookie. To exercise the real redirect gate, run with bypass unset:
 *   $env:NEXT_PUBLIC_E2E_AUTH_BYPASS=''; npx playwright test e2e/middleware-smoke.spec.ts
 */
test.describe('auth middleware smoke', () => {
  test('login page renders brand and credentials gate', async ({ page }) => {
    await page.goto('/login');
    await expect(page.getByRole('heading', { name: /ANAVESHAK/i })).toBeVisible();
    await expect(page.getByLabel(/username/i)).toBeVisible();
    await expect(page.getByLabel(/password/i)).toBeVisible();
    await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
  });

  test('with bypass enabled, dashboard is reachable without cookie', async ({ page }) => {
    // Only meaningful under default playwright.config webServer env.
    test.skip(process.env.NEXT_PUBLIC_E2E_AUTH_BYPASS !== 'true', 'Requires E2E auth bypass');
    await page.route('**/api/v1/**', async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path.endsWith('/auth/me')) {
        return route.fulfill({
          json: {
            user_id: 'e2e',
            username: 'e2e',
            role: 'admin',
            permissions: ['system:admin'],
          },
        });
      }
      return route.fulfill({ status: 200, json: {} });
    });
    await page.goto('/dashboard');
    await expect(page).not.toHaveURL(/\/login/);
  });
});
