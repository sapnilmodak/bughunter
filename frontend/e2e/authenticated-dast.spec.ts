import { expect, test } from '@playwright/test';

const profileA = {
  id: 'role-a-profile',
  name: 'Analyst',
  login_url: 'https://app.example.test/login',
  username_selector: '#email',
  password_selector: '#password',
  submit_selector: 'button[type=submit]',
  success_indicator: '[data-testid=dashboard]',
  username_secret_ref: 'env:ROLE_A_USER',
  password_secret_ref: 'env:ROLE_A_PASS',
  target_scope: 'https://app.example.test',
};

const profileB = {
  ...profileA,
  id: 'role-b-profile',
  name: 'High',
  username_secret_ref: 'env:ROLE_B_USER',
  password_secret_ref: 'env:ROLE_B_PASS',
};

const profileC = {
  ...profileA,
  id: 'role-c-profile',
  name: 'Admin',
  username_secret_ref: 'env:ROLE_C_USER',
  password_secret_ref: 'env:ROLE_C_PASS',
};

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    window.localStorage.setItem(
      'auth-storage',
      JSON.stringify({
        state: {
          user: {
            user_id: 'local-test',
            username: 'tester',
            role: 'admin',
            permissions: ['system:admin'],
          },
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
        json: {
          user_id: 'local-test',
          username: 'tester',
          role: 'admin',
          permissions: ['system:admin'],
        },
      });
      return;
    }
    if (url.pathname.includes('/auth/login')) {
      await route.fulfill({
        json: {
          access_token: 'test-access',
          refresh_token: 'test-refresh',
          token_type: 'bearer',
          user_id: 'local-test',
          username: 'tester',
          role: 'admin',
        },
      });
      return;
    }
    if (url.pathname.includes('/authenticated-dast/profiles')) {
    if (route.request().method() === 'POST') {
      await route.fulfill({ json: { ...profileA, id: 'created-profile', name: 'Created Profile' } });
      return;
    }
    await route.fulfill({ json: [profileA, profileB, profileC] });
      return;
    }
    if (url.pathname.endsWith('/scanner-modules')) {
    await route.fulfill({
      json: [
        {
          module_id: 'authenticated-browser-dast',
          name: 'Authenticated Browser DAST',
          priority: 'P0',
          category: 'DAST',
          maturity: 'live-safe',
          risk_level: 'active-safe',
          description: 'Playwright authenticated crawling',
          capabilities: ['login profiles', 'SPA crawl graph', 'role diff'],
          workflow: ['record-login', 'crawl-authenticated', 'export-evidence'],
          input_schema: {
            type: 'object',
            fields: [
              { name: 'login_profile_id', type: 'string', required: false },
              { name: 'role_a_profile_id', type: 'string', required: false },
              { name: 'role_b_profile_id', type: 'string', required: false },
              { name: 'role_c_profile_id', type: 'string', required: false },
              { name: 'role_diff_enabled', type: 'boolean', required: false, default: false },
            ],
          },
          connectors: ['Playwright'],
        },
      ],
    });
      return;
    }
    if (url.pathname.endsWith('/scanner-modules/runs')) {
    await route.fulfill({
      json: [
        {
          run_id: 'run-12345678',
          module_id: 'authenticated-browser-dast',
          target: 'https://app.example.test',
          status: 'completed',
          config: {},
          progress: { stage: 'complete' },
          statistics: { finding_count: 0 },
          results: {
            execution_summary: {
              login_evidence: { success: true, metadata: { final_url: 'https://app.example.test/app' } },
              attack_coverage: { coverage_percent: 80, total_discovered: 4, tested: 3, skipped: 1, errored: 0, by_status: {}, by_source: {} },
              crawl_coverage: { pages_crawled: 3, forms_discovered: 1, browser_api_call_count: 2 },
              attack_coverage_matrix: [],
              role_diff_status: 'matrix-tested',
              authz_role_matrix: [
                {
                  endpoint: 'https://app.example.test/api/reports/100',
                  method: 'GET',
                  roles: [
                    { role: 'Analyst', status_code: 200, auth_loss: false, body_sample: '{"owner":"low"}' },
                    { role: 'Admin', status_code: 200, auth_loss: false, body_sample: '{"owner":"low"}' },
                  ],
                },
              ],
              role_diff_evidence: [{ proof_type: 'role_diff_replay', why_this_is_real: 'same endpoint replayed' }],
              authz_diff_statistics: { matrix_rows: 1 },
            },
          },
          created_at: 1,
          updated_at: 1,
        },
      ],
    });
      return;
    }
    if (url.pathname.endsWith('/rules')) {
      await route.fulfill({ json: [] });
      return;
    }
    if (url.pathname.includes('/rulepacks/templates')) {
      await route.fulfill({ json: { templates: [], count: 0 } });
      return;
    }
    if (url.pathname.endsWith('/rulepacks/status')) {
      await route.fulfill({ json: { enabled: true, active_templates: 0, active_dir: '', templates: [] } });
      return;
    }
    if (url.pathname.endsWith('/continuous-loop/status')) {
      await route.fulfill({ json: { enabled: false, running: false, targets: [], queue: [] } });
      return;
    }
    if (url.pathname.includes('/exploit-intel') || url.pathname.includes('/feed-intel')) {
      await route.fulfill({ json: { status: 'ready', capabilities: [], safety_gates: [], indexed_entries: 0, record_count: 0 } });
      return;
    }
    await route.fulfill({ json: {} });
  });
});

test('authenticated DAST profile and role diff workflow is visible', async ({ page }) => {
  await page.goto('/scanner-intelligence');

  await expect(page.getByText('Authenticated DAST Login Profiles')).toBeVisible();
  await expect(page.getByText('Analyst', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Use' }).first().click();
  await expect(page.getByText('Loaded profile into Authenticated Browser DAST: Analyst')).toBeVisible();

  await page.getByRole('button', { name: 'Authenticated Browser DAST' }).click();
  await page.getByRole('combobox').first().selectOption('role-a-profile');
  await page.getByRole('combobox').nth(1).selectOption('role-b-profile');
  await page.getByRole('combobox').nth(2).selectOption('role-c-profile');
  await page.getByRole('button', { name: 'Apply Role Diff Config' }).click();

  await expect(page.getByText('Loaded role diff profiles: Analyst vs High vs Admin')).toBeVisible();
  await expect(page.getByText('Role Matrix Diff')).toBeVisible();
  await expect(page.getByText('Response diff evidence JSON')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Replay', exact: true })).toHaveAttribute(
    'href',
    '/api/v1/authenticated-dast/runs/run-12345678/replay-export'
  );
});
