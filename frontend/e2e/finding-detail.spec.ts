/**
 * Finding detail page (/findings/[scanId]/[index]) and the Workbench (/analysis/[scanId]) with a scan that has findings.
 * The API is mocked: a real scan with findings needs a vulnerable target, and an unknown id makes the dev-user API answer 401
 * (the page then correctly sends you to /login), so this checks the UI contract with realistic data instead.
 */
import { expect, test, type Page } from '@playwright/test';

const FINDING = {
  scan_id: 'scan_1', finding_index: 0, vulnerability: 'SQL injection', severity: 'high', status: 'open', endpoint: 'https://app.example.com/api/users',
  description: 'The id parameter is concatenated into a SQL query.', created_at: '2026-11-01T10:00:00Z', updated_at: '2026-11-02T10:00:00Z', verified: false,
  evidence: { parameter: 'id', payload: "1' OR '1'='1" }, remediation: { steps: ['Use parameterised queries'], priority: 'high' },
  related_findings: [], comments: [], request: { method: 'GET', url: 'https://app.example.com/api/users?id=1', parameter: 'id', payload: "1' OR '1'='1" },
  response: { status_code: 500, body: 'SQL syntax error' },
};
const SCAN = { job_id: 'scan_1', target: 'https://app.example.com', state: 'completed', created_at: 1_700_000_000, updated_at: 1_700_000_500, progress: {} };

async function mock(page: Page) {
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    const ok = (json: unknown) => route.fulfill({ json });
    if (path.endsWith('/auth/me')) return ok({ user_id: 'e2e', username: 'e2e', role: 'admin', permissions: ['system:admin'] });
    if (/\/findings\/scan_1\/0$/.test(path)) return ok(FINDING);
    if (/\/findings\/scan_1\/0\/(related|proof|replay-bundle)$/.test(path)) return ok([]);
    if (path.endsWith('/scans/scan_1')) return ok(SCAN);
    if (path.endsWith('/scans/scan_1/findings')) return ok([FINDING]);
    if (path.includes('/validation')) return ok({ scan_id: 'scan_1', results: [] });
    if (path.includes('/attack-graph')) return ok({ nodes: [], edges: [], suggested_chains: [], sources: [] });
    if (path.includes('/runs')) return ok({ runs: [], items: [], total: 0 });
    return ok({ items: [], total: 0 });
  });
}

test.describe.configure({ retries: 2 });   // pages load through a software-GL browser in a container: a cold load can stall, a real regression fails every attempt
test.describe('Finding detail', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => { try { Object.defineProperty(Navigator.prototype, 'onLine', { get: () => true }); } catch { /* ignore */ } });
    await mock(page);
  });

  test('renders the finding, evidence and the new header', async ({ page }) => {
    await page.goto('/findings/scan_1/0');
    await expect(page.getByText('SQL injection').first()).toBeVisible({ timeout: 20000 });
    await expect(page.getByText(/concatenated into a SQL query/)).toBeVisible();
    await expect(page.locator('.console-title').first()).toBeVisible();
    await expect(page).not.toHaveURL(/login/);
  });

  test('workbench with a completed scan shows the header and tools', async ({ page }) => {
    await page.goto('/analysis/scan_1');
    await expect(page.locator('.console-title').first()).toHaveText('Workbench', { timeout: 20000 });
    await expect(page.getByRole('button', { name: /Run full pipeline/ })).toBeVisible();
    await expect(page.getByText('https://app.example.com').first()).toBeVisible();
  });
});
