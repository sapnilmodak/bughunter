import { expect, test } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    window.localStorage.setItem(
      'auth-storage',
      JSON.stringify({
        state: {
          user: { user_id: 'local-test', username: 'tester', role: 'admin', permissions: ['system:admin'] },
          isAuthenticated: true,
        },
        version: 0,
      })
    );
  });

  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url());

    if (url.pathname.includes('/auth/me')) {
      await route.fulfill({
        json: { user_id: 'local-test', username: 'tester', role: 'admin', permissions: ['system:admin'] },
      });
      return;
    }

    if (url.pathname.endsWith('/fp-tracking/rate')) {
      await route.fulfill({
        json: [
          { vuln_class: 'sqli', total_runs: 2, fp_rate: 0.0 },
          { vuln_class: 'ssrf', total_runs: 1, fp_rate: 1.0 },
        ],
      });
      return;
    }

    if (url.pathname.endsWith('/fp-tracking/history')) {
      await route.fulfill({
        json: [
          {
            id: 1,
            test_id: 'sqli_lab.union_boolean_extraction',
            vuln_class: 'sqli',
            expected_result: 'vulnerable',
            last_run_at: 1735689600,
            last_actual_result: 'vulnerable',
            matches_expected: true,
            proof_status: 'validated',
          },
          {
            id: 2,
            test_id: 'ssrf_lab.internal_callback_leak',
            vuln_class: 'ssrf',
            expected_result: 'vulnerable',
            last_run_at: 1735689600,
            last_actual_result: 'not_vulnerable',
            matches_expected: false,
          },
        ],
      });
      return;
    }

    await route.fulfill({ json: {} });
  });
});

test('fp-tracking page shows rate chart and history table with a mismatch row', async ({ page }) => {
  await page.goto('/fp-tracking');

  await expect(page.getByText('False-Positive Rate by Vulnerability Class')).toBeVisible();
  await expect(page.getByText('sqli (2 runs)')).toBeVisible();
  await expect(page.getByText('ssrf (1 runs)')).toBeVisible();

  await expect(page.getByText('sqli_lab.union_boolean_extraction')).toBeVisible();
  await expect(page.getByText('Mismatch')).toBeVisible();
});
