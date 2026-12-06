/**
 * Minimal Phase 1 UI smoke — no full authenticated e2e.
 *
 * Auth bypass: Playwright webServer sets NEXT_PUBLIC_E2E_AUTH_BYPASS=true
 * (see playwright.config.ts). middleware.ts short-circuits the access_token
 * cookie gate when that flag is set. Do not enable the bypass in production.
 */
import { expect, test } from '@playwright/test';

test.describe('Phase 1 smoke', () => {
  test('login page renders gate fields', async ({ page }) => {
    await page.goto('/login');
    await expect(page.getByRole('heading', { name: /ANAVESHAK/i })).toBeVisible();
    await expect(page.getByLabel(/username/i)).toBeVisible();
    await expect(page.getByLabel(/password/i)).toBeVisible();
    await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
  });

  test('integrations empty state (API mocked)', async ({ page }) => {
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
      if (path.includes('/integrations')) {
        return route.fulfill({ json: [] });
      }
      return route.fulfill({ status: 200, json: {} });
    });

    await page.goto('/integrations');
    await expect(page.getByText(/No integrations configured/i)).toBeVisible();
    await expect(page.getByRole('button', { name: /Add your first integration/i })).toBeVisible();
  });

  test('scans empty state (API mocked)', async ({ page }) => {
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
      if (path.includes('/scans')) {
        return route.fulfill({
          json: { items: [], total: 0, limit: 50, offset: 0 },
        });
      }
      return route.fulfill({ status: 200, json: {} });
    });

    await page.goto('/scans');
    await expect(page.getByText(/No scans found/i)).toBeVisible();
  });
});
