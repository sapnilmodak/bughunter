import { expect, test } from '@playwright/test';

const scanId = 'scan-test-1';
const findingIndex = 0;

const findingFixture = {
  scan_id: scanId,
  finding_index: findingIndex,
  vulnerability: 'sql_injection',
  severity: 'high',
  status: 'open',
  fingerprint: 'fp-test-1',
  endpoint: 'https://app.example.test/api/search',
  description: 'SQL injection in search parameter',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  remediation: { steps: ['Use parameterized queries'], priority: 'high' },
  related_findings: [],
  proof: {
    finding_id: `${scanId}_${findingIndex}`,
    evidence_type: 'request_response',
    confidence: 'high',
    validation_level: 'active-safe',
    status: 'needs_analyst_review',
    replay_steps: [],
    redacted_request: { method: 'GET', url: 'https://app.example.test/api/search' },
    redacted_response: { status_code: 403 },
    why_this_is_real: 'The response contained vulnerability-specific signatures after a controlled probe.',
    why_this_is_not_noise: 'Sensitive request/response data is redacted.',
    waf_signal: {
      waf_detected: true,
      waf_vendor: 'cloudflare',
      rate_limited: false,
      blocked_probe_count: 2,
    },
    automated_validation: {
      status: 'LIKELY',
      reasons: ['endpoint_reachable'],
    },
    generated_at: 1735689600,
  },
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
    const method = route.request().method();

    if (url.pathname.includes('/auth/me')) {
      await route.fulfill({
        json: { user_id: 'local-test', username: 'tester', role: 'admin', permissions: ['system:admin'] },
      });
      return;
    }

    if (url.pathname.endsWith(`/findings/${scanId}/${findingIndex}/reclassify`) && method === 'POST') {
      await route.fulfill({
        json: {
          finding_id: `${scanId}_${findingIndex}`,
          proof: {
            ...findingFixture.proof,
            status: 'informational',
            waf_signal: { waf_detected: false, waf_vendor: null, rate_limited: false, blocked_probe_count: 0 },
          },
          reclassified_at: 1735689700,
        },
      });
      return;
    }

    if (url.pathname.endsWith(`/findings/${scanId}/${findingIndex}`) && method === 'GET') {
      await route.fulfill({ json: findingFixture });
      return;
    }

    if (url.pathname.includes('/comments') && method === 'GET') {
      await route.fulfill({ json: [] });
      return;
    }

    await route.fulfill({ json: {} });
  });
});

test('finding detail page shows WAF-flagged proof status and allows reclassify', async ({ page }) => {
  await page.goto(`/findings/${scanId}/${findingIndex}`);

  await expect(page.getByText('WAF Detected — Needs Review')).toBeVisible();
  await expect(page.getByText(/A WAF \(cloudflare\)/)).toBeVisible();

  const retryButton = page.getByRole('button', { name: 'Retry & Reclassify' });
  await expect(retryButton).toBeVisible();
  await retryButton.click();

  await expect(page.getByText('Reclassified — proof status refreshed.')).toBeVisible();
});

test('transport findings show scanner evidence and export an analyst bundle', async ({ page }) => {
  const assessment = {
    profile: 'transport.http_cleartext',
    title: 'HTTP transport',
    source: 'URL discovery',
    status: 'signal_only',
    summary: 'The scanner flagged an HTTP URL. No response was captured for that URL.',
    next_step: 'Review the exact HTTP endpoint and record its response status and redirect scheme.',
    facts: {},
  };
  await page.route(`**/api/v1/findings/${scanId}/${findingIndex}`, (route) => route.fulfill({
    json: {
      ...findingFixture,
      vulnerability: 'insecure_transport',
      endpoint: 'http://app.example.test:8080/',
      description: 'Endpoint served over plain HTTP',
      proof: { ...findingFixture.proof, assessment },
    },
  }));
  await page.route(`**/api/v1/findings/${scanId}/${findingIndex}/replay-bundle`, (route) => route.fulfill({
    json: { bundle_id: `evidence-${scanId}-${findingIndex}`, evidence: { assessment } },
  }));

  await page.goto(`/findings/${scanId}/${findingIndex}`);
  await expect(page.getByText(assessment.summary, { exact: true })).toBeVisible();
  await expect(page.getByText('Needs evidence', { exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Open finding workflow' })).toHaveAttribute('href', '#finding-workflow');
  await expect(page.getByRole('link', { name: 'Scanner evidence' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Exploit / PoC' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Retry & Reclassify' })).toHaveCount(0);
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export Evidence' }).click();
  expect((await download).suggestedFilename()).toBe(`evidence-${scanId}-${findingIndex}.json`);

  await page.getByRole('button', { name: 'Verify', exact: true }).click();
  await expect(page.getByText('The scanner evidence is insufficient', { exact: false })).toBeVisible();
  const confirm = page.getByRole('button', { name: 'Confirm verified' });
  await expect(confirm).toBeDisabled();
  await page.getByLabel('How did you confirm this?').fill('Observed and recorded the original HTTP response.');
  await expect(confirm).toBeEnabled();
});

test('cloud scanner exposes source facts with a separate evidence download', async ({ page }) => {
  const id = 'cspm-evidence-test';
  const assessment = {
    profile: 'cspm',
    title: 'Cloud configuration',
    source: 'Cloud posture scanner',
    status: 'evidence_captured',
    summary: 'The scanner recorded the facts below.',
    next_step: 'Compare the configuration with the approved cloud policy.',
    facts: { Rule: 'LOG-001', 'Resource type': 'example_resource', 'Configuration path': 'settings.logging' },
    finding_ref: `${id}:findings:0`,
  };
  await page.route('**/api/v1/workspaces*', (route) => route.fulfill({
    json: { workspaces: [{ workspace_id: 'evidence-team', name: 'Evidence team' }], count: 1 },
  }));
  await page.route(`**/api/v1/cspm/${id}*`, (route) => route.fulfill({
    json: {
      scan_id: id, file_path: 'main.tf', scan_mode: 'terraform', status: 'completed',
      created_at: 1735689600, updated_at: 1735689700,
      results: {
        scan_mode: 'terraform', resources_scanned: 1, files_parsed: ['main.tf'], files_skipped: [],
        counts_by_category: { logging: 1 }, counts_by_severity: { medium: 1 },
        risk_score: 30, risk_band: 'minor concerns', summary: 'One configuration finding.',
        findings: [{
          rule_id: 'LOG-001', category: 'logging', severity: 'medium', resource_type: 'example_resource',
          resource_name: 'example', description: 'Logging configuration detected', file: 'main.tf',
          path: 'settings.logging', assessment,
        }],
      },
    },
  }));

  await page.goto(`/cspm/${id}`);
  await page.getByRole('row', { name: /Logging configuration detected/ }).click();
  await expect(page.getByText(assessment.next_step, { exact: true })).toBeVisible();
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export Evidence' }).click();
  expect((await download).suggestedFilename()).toBe(`evidence-${id}-findings-0.json`);
});
