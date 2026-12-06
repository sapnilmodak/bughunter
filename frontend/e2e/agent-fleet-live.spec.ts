/**
 * /agent-fleet against REAL data. Skipped unless LIVE_API points at the Phase 5 end-to-end harness (tests/agentfleet/e2e/run_live_ui.ps1), where a real agent container enrolled, applied a signed
 * policy, ran two diagnostics and was revoked. The browser requests are forwarded unchanged to the real operator routers and service layer (only authentication is a header-driven fake), so every
 * value asserted here was produced by the real control plane from the real agent's reports. Nothing in this file contains an API payload.
 */
import { expect, test, type Page } from '@playwright/test';

const LIVE = process.env.LIVE_API;
test.skip(!LIVE, 'set LIVE_API to run against the real harness');

async function proxy(page: Page, calls: string[]) {
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const u = new URL(req.url());
    calls.push(`${req.method()} ${u.pathname}`);
    const headers = { ...req.headers(), 'x-test-role': 'admin', 'x-test-user': 'lead' };
    delete (headers as Record<string, string>).host;
    const resp = await route.fetch({ url: `${LIVE}${u.pathname}${u.search}`, headers });
    await route.fulfill({ response: resp });
  });
}

test.describe('Agent fleet (real data)', () => {
  test.describe.configure({ retries: 1 });
  test.use({ viewport: { width: 1440, height: 1100 }, contextOptions: { reducedMotion: 'reduce' } });
  let calls: string[] = [];
  test.beforeEach(async ({ page }) => {
    calls = [];
    await page.addInitScript(() => { try { Object.defineProperty(Navigator.prototype, 'onLine', { get: () => true }); window.sessionStorage.setItem('ic.ws', 'w1'); } catch { /* ignore */ } });
    await proxy(page, calls);
  });

  test('overview counts come from the stored records', async ({ page }) => {
    await page.goto('/agent-fleet');
    await expect(page.getByRole('heading', { name: 'Agent Fleet' })).toBeVisible({ timeout: 60000 });
    await expect(page.getByText(/1 registered · 1 revoked/)).toBeVisible();
    await expect(page.getByText(/Diagnostics:.*2 succeeded/)).toBeVisible();
    await expect(page.getByText(/never from registration/)).toBeVisible();
  });

  test('fleet drawer shows the real agent, its policy, its two diagnostics and the OS it reported', async ({ page }) => {
    await page.goto('/agent-fleet#fleet');
    await page.getByRole('button', { name: 'e2e-agent' }).click({ timeout: 60000 });
    const dlg = page.getByRole('dialog', { name: /Agent e2e-agent/ });
    await expect(dlg.getByText(/e2e-baseline v1/)).toBeVisible();
    await expect(dlg.getByText('agent.self_test@1.0.0')).toBeVisible();
    await expect(dlg.getByText('host.os_inventory@1.0.0')).toBeVisible();
    await expect(dlg.getByText(/"os_name"/)).toBeVisible();
    await expect(dlg.getByText(/linux\+container|windows/).first()).toBeVisible();
    await expect(dlg.getByText('revoked').first()).toBeVisible();
  });

  test('enrollment history, capability registry and policy come from the database', async ({ page }) => {
    await page.goto('/agent-fleet#enrollment');
    await expect(page.getByText('e2e-agent').first()).toBeVisible({ timeout: 60000 });
    await page.goto('/agent-fleet#capabilities');
    for (const id of ['agent.self_test', 'host.os_inventory', 'host.software_inventory', 'net.reachability', 'security.control_check']) await expect(page.getByRole('button', { name: id })).toBeVisible({ timeout: 60000 });
    await expect(page.getByRole('cell', { name: 'cap-pub' })).toBeVisible();
    await expect(page.getByRole('cell', { name: 'rel-pub' })).toBeVisible();
    await page.goto('/agent-fleet#policies');
    await page.getByRole('button', { name: 'e2e-baseline' }).click({ timeout: 60000 });
    await expect(page.getByRole('dialog', { name: /Policy e2e-baseline/ }).getByText(/"agent.self_test"/)).toBeVisible();
  });

  test('diagnostics: results the agent signed are shown with their evidence, and a revoked agent cannot be targeted', async ({ page }) => {
    await page.goto('/agent-fleet#diagnostics');
    await expect(page.getByRole('cell', { name: /agent\.self_test/ }).first()).toBeVisible({ timeout: 60000 });
    await page.getByRole('button', { name: 'Details' }).first().click();
    const dlg = page.getByRole('dialog', { name: /Diagnostic/ });
    await expect(dlg.getByText(/Result \(signed by the agent\)/)).toBeVisible({ timeout: 30000 });
    await expect(dlg.getByText(/stored as evidence/)).toBeVisible();
    await dlg.getByRole('button', { name: 'Close' }).click();
    // the revoked agent is not offered as a target (only enrolled agents are): the picker holds just its placeholder
    expect(await page.getByLabel('Diagnostic agent').locator('option').count()).toBe(1);
  });

  test('audit trail lists real events and the hash chain verifies', async ({ page }) => {
    await page.goto('/agent-fleet#audit');
    await expect(page.getByRole('button', { name: 'fleet.diagnostic.succeeded' }).first()).toBeVisible({ timeout: 60000 });
    await expect(page.getByRole('button', { name: 'fleet.policy.created' }).first()).toBeVisible();
    await page.getByRole('button', { name: 'Verify audit chain' }).click();
    await expect(page.getByText(/\d+ events, chain intact/)).toBeVisible({ timeout: 30000 });
  });

  test('updates show the real signed release and its rolled-back deployment; health states that nothing is estimated', async ({ page }) => {
    await page.goto('/agent-fleet#health');
    await expect(page.getByText(/nothing is estimated/)).toBeVisible({ timeout: 60000 });
    await page.goto('/agent-fleet#updates');
    await expect(page.getByRole('cell', { name: '1.4.0' }).first()).toBeVisible({ timeout: 60000 });   // the release the scenario built, signed and registered
    await expect(page.getByRole('button', { name: 'e2e-update' })).toBeVisible();
    await page.getByRole('button', { name: 'e2e-update' }).click();
    const dlg = page.getByRole('dialog', { name: /Deployment e2e-update/ });
    await expect(dlg.getByText('rolled back').first()).toBeVisible();
    await expect(dlg.getByText(/Promotion is refused until every target of the current stage reports applied/)).toBeVisible();
    expect(calls.some((c) => c.includes('/agents/updates'))).toBeTruthy();
  });
});
