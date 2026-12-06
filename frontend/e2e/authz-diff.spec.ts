import { expect, test } from '@playwright/test';

const runFixture = {
  run_id: 'authz-diff-abc123',
  scan_id: null,
  target: 'https://app.example.test',
  matrix: [
    {
      endpoint: 'https://app.example.test/api/reports/1',
      method: 'PUT',
      roles: [
        { role: 'low', status_code: 200, auth_loss: false, body_sample: '{"ok":true}' },
        { role: 'high', status_code: 200, auth_loss: false, body_sample: '{"ok":true}' },
      ],
      mutation_reverted: true,
      generated_at: 1735689600,
    },
  ],
  evidence: [],
  findings: [
    {
      vulnerability: 'multi_role_authorization_diff',
      endpoint: 'https://app.example.test/api/reports/1',
      parameter: '',
      payload: 'role-matrix-replay',
      confidence: 0.78,
      severity: 'high',
      method: 'PUT',
      evidence: {},
    },
  ],
  statistics: {
    roles: 2,
    endpoints_tested: 1,
    matrix_rows: 1,
    finding_count: 1,
    methods_tested: ['PUT'],
  },
  created_at: 1735689600,
};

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
    const method = route.request().method();

    if (url.pathname.includes('/auth/me')) {
      await route.fulfill({
        json: { user_id: 'local-test', username: 'tester', role: 'admin', permissions: ['system:admin'] },
      });
      return;
    }

    if (url.pathname.endsWith('/authz-diff/run') && method === 'POST') {
      await route.fulfill({ json: runFixture });
      return;
    }

    if (url.pathname.endsWith('/authz-diff/runs') && method === 'GET') {
      await route.fulfill({
        json: [
          {
            run_id: runFixture.run_id,
            scan_id: null,
            target: runFixture.target,
            endpoints_tested: 1,
            methods_tested: ['PUT'],
            finding_count: 1,
            created_at: runFixture.created_at,
          },
        ],
      });
      return;
    }

    if (url.pathname.endsWith(`/authz-diff/runs/${runFixture.run_id}`) && method === 'GET') {
      await route.fulfill({ json: runFixture });
      return;
    }

    await route.fulfill({ json: {} });
  });
});

test('authz diff page runs a matrix replay and shows write-path revert status', async ({ page }) => {
  await page.goto('/authz-diff');

  await expect(page.getByText('New Authorization Diff Run')).toBeVisible();

  await page.getByPlaceholder('https://app.example.test', { exact: true }).fill('https://app.example.test');
  await page.getByPlaceholder('https://app.example.test/api/reports/1').fill('https://app.example.test/api/reports/1');
  await page.getByRole('combobox').first().selectOption('PUT');
  await page.getByLabel('Safe to mutate').check();
  await page.getByPlaceholder('role name (e.g. low-privilege)').first().fill('low');
  await page.getByPlaceholder('role name (e.g. low-privilege)').nth(1).fill('high');

  await page.getByRole('button', { name: 'Run Authorization Diff' }).click();

  await expect(page.getByText('Run started: authz-diff-abc123')).toBeVisible();
  await expect(page.getByText('Run Results')).toBeVisible();
  await expect(page.locator('tbody').getByText('Reverted')).toBeVisible();
  await expect(page.getByText('1 findings').first()).toBeVisible();
});
