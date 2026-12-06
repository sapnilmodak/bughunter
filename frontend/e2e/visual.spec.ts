/**
 * Visual regression for the command-center UI. The API is mocked and motion is switched off (prefers-reduced-motion stops the flow
 * dashes and the globe's auto-rotation), so a screenshot only changes when the page's layout, colours or components change.
 *
 * Baselines live in e2e/visual.spec.ts-snapshots and are PLATFORM-SPECIFIC (fonts differ per OS). They were generated on Linux:
 *
 *   docker run --rm -v "<repo>/frontend:/app" -w /app --network host mcr.microsoft.com/playwright:v1.61.1-noble \
 *     npx playwright test e2e/visual.spec.ts --update-snapshots
 *
 * (with the app served on PLAYWRIGHT_BASE_URL, auth bypass on, see playwright.config.ts). A failing diff is saved under test-results/.
 * On macOS/Windows these tests will differ from the Linux baselines: run them in the container above, or generate local baselines.
 */
import { expect, test, type Page } from '@playwright/test';

const OVERVIEW = {
  assets_total: 19, assets_by_type: { source_file: 16, repository: 3 }, findings_total: 30, findings_active: 30, findings_verified: 13, findings_unverified: 17,
  findings_by_severity: { high: 1, medium: 11, low: 17, info: 1 }, relationships_total: 46, relationships_by_status: { observed: 46 }, evidence_total: 38,
  evidence_integrity_failures: 0, ingestion_success_rate: 1, ingestion_failed: 0, ingestion_batches: { completed: 1 }, data_quality_issues: 0,
  events_by_status: { processed: 5 }, correlation_groups: 0, high_risk_assets: 5,
};
const READINESS = {
  workspace_id: 'w1', summary: { adapters: 1, with_data: 1, runnable: 0, needs_assignment: 0, total_available: 4, total_ingested: 4 },
  items: [{ adapter_id: 'platform-audit', description: 'd', source_table: 'pa_runs', workspace_scoped: false, produced_by: 'p', ui_path: '/platform-audit', source_rows_available: 4,
    records_ingested: 4, pending_estimate: 0, state: 'synced', runnable: false, needs_assignment: false, owner: 'this_workspace', running: false, hint: '', last_batch: null, last_ingested_at: null }],
};
const SUMMARY = {
  run_id: 'r1', profile: 'platform', languages: { Python: 967 }, target: { type: 'self', name: 'app', branch: null, url: null }, repositories: 1, frontend_modules: 63, backend_services: 5,
  api_endpoints: 723, unauthenticated_api_endpoints: 5, database_tables: 153, migrations: 34, engines: 31, dependencies: 89, test_files: 211, tests_discovered: 1816,
  tests_statically_skipped: 5, tests_passing: null, tests_failing: null, broken_components: 0, critical_technical_debt: 0, stale_reviews: 0, pending_audit_tasks: 0,
  frontend_status_breakdown: { IMPLEMENTED_UNVERIFIED: 63 }, open_findings_by_severity: { high: 1, medium: 7, low: 6, info: 1 }, open_technical_debt_by_severity: { medium: 2, low: 3 },
  evidence_records: 1595, relationships: 580, background_workers: 6, background_task_call_sites: 58,
};
const GRAPH = {
  nodes: Array.from({ length: 40 }, (_, i) => ({ id: `n${i}`, kind: i % 3 === 0 ? 'finding' : 'asset', type: i % 3 === 0 ? 'finding' : ['url', 'hostname', 'source_file', 'repository'][i % 4], label: `node ${i}`, status: 'active', severity: ['high', 'medium', 'low'][i % 3] })),
  edges: Array.from({ length: 55 }, (_, i) => ({ rel_id: `e${i}`, rel_type: 'AFFECTED_BY', source_id: `n${i % 40}`, target_id: `n${(i * 7 + 3) % 40}`, status: 'observed', confidence: 0.8, first_observed: 1, last_observed: 2 })),
  truncated: false, limit: 200,
};
const SCANS = Array.from({ length: 9 }, (_, i) => ({
  scan_id: `s${i}`, status: ['completed', 'completed', 'completed', 'queued', 'failed'][i % 5], created_at: 1_700_000_000 + i * 3600, filename: `project-${i}.zip`,
  file_path: `uploads/project-${i}.zip`, target: `project-${i}`, summary: { total_findings: i * 3, critical: i % 2, high: i % 3 }, findings_count: i * 3,
}));

async function mockApi(page: Page) {
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    const ok = (json: unknown) => route.fulfill({ json });
    if (path.endsWith('/auth/me')) return ok({ user_id: 'e2e', username: 'e2e', role: 'admin', permissions: ['system:admin'] });
    if (path.endsWith('/workspaces')) return ok({ workspaces: [{ workspace_id: 'w1', name: 'demo', description: 'Demo workspace', created_at: 1_700_000_000 }], count: 1 });
    if (path.endsWith('/intelligence/overview')) return ok(OVERVIEW);
    if (path.endsWith('/ingestion/readiness')) return ok(READINESS);
    if (path.endsWith('/graph/query')) return ok(GRAPH);
    if (path.endsWith('/platform-audit/summary')) return ok(SUMMARY);
    if (path.endsWith('/platform-audit/runs')) return ok({ items: [{ run_id: 'r1', status: 'completed', scope_root: 'app', target_type: 'self', created_at: 1_700_000_000, started_at: 1_700_000_000, completed_at: 1_700_000_100, error: null }], total: 1, limit: 50, offset: 0 });
    if (path.endsWith('/sast') || path.endsWith('/secrets') || path.endsWith('/sca')) return ok(SCANS);
    return ok({ items: [], total: 0 });
  });
}

test.describe.configure({ retries: 2 });   // pages load through a software-GL browser in a container: a cold load can stall, a real regression fails every attempt
test.describe('Visual baselines', () => {
  test.use({ viewport: { width: 1440, height: 1100 }, contextOptions: { reducedMotion: 'reduce' } });
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => { try { Object.defineProperty(Navigator.prototype, 'onLine', { get: () => true }); } catch { /* ignore */ } });
    await mockApi(page);
  });

  const snap = { maxDiffPixelRatio: 0.03, animations: 'disabled' as const };

  test('Intelligence Core command center', async ({ page }) => {
    // The 2D renderer is used here: software-GL output (WebGL in a container) is not pixel-stable. WebGL has its own test in command-center.spec.ts.
    await page.addInitScript(() => { try { window.localStorage.setItem('ui.globe', 'canvas'); } catch { /* ignore */ } });
    await page.goto('/intelligence');
    await expect(page.getByRole('heading', { name: 'Intelligence Command Center' })).toBeVisible();
    await expect(page.getByRole('img', { name: /Relationship globe/ })).toBeVisible();
    await page.waitForTimeout(1500);
    await expect(page.locator('main, .content-inner').first()).toHaveScreenshot('intelligence-overview.png', snap);
  });

  test('Platform Intelligence command center', async ({ page }) => {
    await page.goto('/platform-audit');
    await expect(page.getByRole('heading', { name: 'Platform Intelligence' })).toBeVisible();
    await expect(page.getByRole('button', { name: /Evidence records: 1595/ })).toBeVisible();
    await page.waitForTimeout(800);
    await expect(page.locator('main, .content-inner').first()).toHaveScreenshot('platform-intelligence-overview.png', snap);
  });

  test('Scanner list page with status hero and insights', async ({ page }) => {
    await page.clock.setFixedTime(new Date('2023-11-16T00:00:00Z'));   // relative times ("about 3 years ago") must not drift
    await page.goto('/sast');
    await expect(page.locator('.console-title').first()).toBeVisible();
    await page.waitForTimeout(1200);
    await expect(page.locator('main, .content-inner').first()).toHaveScreenshot('sast-list.png', snap);
  });

  test('Dashboard', async ({ page }) => {
    await page.goto('/dashboard');
    await expect(page.locator('.console-title').first()).toBeVisible();
    await page.waitForTimeout(1200);
    await expect(page.locator('main, .content-inner').first()).toHaveScreenshot('dashboard.png', snap);
  });

  for (const [name, route, file] of [['New scan form with the step ribbon', '/scans/new', 'scans-new.png'], ['Settings with the step ribbon', '/settings', 'settings.png'], ['Recon form', '/recon/new', 'recon-new.png']] as const) {
    test(name, async ({ page }) => {
      await page.goto(route);
      await expect(page.locator('.console-title').first()).toBeVisible();
      await expect(page.getByTestId('step-ribbon')).toBeVisible();
      await page.waitForTimeout(800);
      await expect(page.locator('main, .content-inner').first()).toHaveScreenshot(file, snap);
    });
  }

  test('Workspaces list with the shared header', async ({ page }) => {
    await page.goto('/workspaces');
    await expect(page.getByRole('heading', { name: 'Workspaces' })).toBeVisible();
    await page.waitForTimeout(500);
    await expect(page.locator('main, .content-inner').first()).toHaveScreenshot('workspaces.png', snap);
  });
});
