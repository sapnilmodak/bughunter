/**
 * Command-center UI: the flow hub, wheels and KPI tiles of Intelligence Core and Platform Intelligence render from API data,
 * and a full-page screenshot is attached to the report for visual review (`npx playwright show-report`).
 *
 * The API is mocked (see smoke.spec.ts for the auth-bypass convention), so this checks the UI contract, not the backend:
 * the backend is covered by tests/intelligence and tests/platform_audit, and by the browser run against a real stack.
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
  nodes: Array.from({ length: 30 }, (_, i) => ({ id: `n${i}`, kind: i % 3 === 0 ? 'finding' : 'asset', type: i % 3 === 0 ? 'finding' : 'url', label: `node ${i}`, status: 'active', severity: ['high', 'medium', 'low'][i % 3] })),
  edges: Array.from({ length: 40 }, (_, i) => ({ rel_id: `e${i}`, rel_type: 'AFFECTED_BY', source_id: `n${i % 30}`, target_id: `n${(i * 7 + 3) % 30}`, status: 'observed', confidence: 0.8, first_observed: 1, last_observed: 2 })),
  truncated: false, limit: 200,
};

async function mockApi(page: Page) {
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    const ok = (json: unknown) => route.fulfill({ json });
    if (path.endsWith('/auth/me')) return ok({ user_id: 'e2e', username: 'e2e', role: 'admin', permissions: ['system:admin', 'platform_audit:run', 'platform_audit:manage', 'intelligence:ingest'] });
    if (path.endsWith('/workspaces')) return ok({ workspaces: [{ workspace_id: 'w1', name: 'demo', created_at: 1 }], count: 1 });
    if (path.endsWith('/intelligence/overview')) return ok(OVERVIEW);
    if (path.endsWith('/ingestion/readiness')) return ok(READINESS);
    if (path.endsWith('/graph/query')) return ok(GRAPH);
    if (path.endsWith('/platform-audit/summary')) return ok(SUMMARY);
    if (path.endsWith('/platform-audit/runs')) return ok({ items: [{ run_id: 'r1', status: 'completed', scope_root: 'app', target_type: 'self', created_at: 1, started_at: 1, completed_at: 2, error: null }], total: 1, limit: 50, offset: 0 });
    return ok({ items: [], total: 0 });
  });
}

test.describe.configure({ retries: 2 });   // pages load through a software-GL browser in a container: a cold load can stall, a real regression fails every attempt
test.describe('Command center', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => { try { Object.defineProperty(Navigator.prototype, 'onLine', { get: () => true }); } catch { /* ignore */ } });
    await mockApi(page);
  });

  test('Intelligence Core overview: flow hub, wheels and tiles', async ({ page }, info) => {
    await page.goto('/intelligence');
    await expect(page.getByRole('heading', { name: 'Intelligence Command Center' })).toBeVisible();
    await expect(page.getByRole('button', { name: /Canonical assets: 19/ })).toBeVisible();      // hub of the flow diagram
    await expect(page.getByRole('button', { name: /high: 1/ })).toBeVisible();                   // severity node on the right
    await expect(page.getByRole('group', { name: /assets breakdown/ })).toBeVisible();            // radial wheel
    await expect(page.getByText('Ingestion success')).toBeVisible();
    await info.attach('intelligence-overview', { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' });
  });

  test('Platform Intelligence overview: architecture flow, three wheels, tiles', async ({ page }, info) => {
    await page.goto('/platform-audit');
    await expect(page.getByRole('heading', { name: 'Platform Intelligence' })).toBeVisible();
    await expect(page.getByRole('button', { name: /Evidence records: 1595/ })).toBeVisible();
    await expect(page.getByRole('button', { name: /API endpoints: 723/ })).toBeVisible();
    await expect(page.getByText('API authentication coverage')).toBeVisible();
    await expect(page.getByText('Open technical debt')).toBeVisible();
    await info.attach('platform-intelligence-overview', { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' });
  });

  test('Intelligence Core globe renders with WebGL and draws something', async ({ page }) => {
    await page.goto('/intelligence');
    const globe = page.getByRole('img', { name: /Relationship globe/ });
    await expect(globe).toBeVisible({ timeout: 30000 });
    const hasGl = await page.evaluate(() => { const c = document.createElement('canvas'); return !!(c.getContext('webgl2') || c.getContext('webgl')); });
    test.skip(!hasGl, 'no WebGL in this browser: the 2D fallback is used instead');
    await page.waitForTimeout(1500);
    const png = await globe.screenshot();
    expect(png.length, 'a blank canvas compresses to almost nothing').toBeGreaterThan(8000);
  });
});