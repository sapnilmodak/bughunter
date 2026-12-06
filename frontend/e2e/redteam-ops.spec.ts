/**
 * /redteam-ops (Phase 4B): UI contract + visual baselines with a mocked API (no backend needed). Functional behaviour against the real API is covered by tests/redteam_ops and the
 * browser run documented in docs/phase4b. Baselines are Linux-specific (see visual.spec.ts).
 */
import { expect, test, type Page } from '@playwright/test';

const NOW = 1_800_000_000;
const OVERVIEW = {
  controllers: { registered: 3, by_status: { READY: 2, DEGRADED: 1 }, healthy: 2, degraded: 1, unhealthy: 0 }, endpoints: { total: 2, active: 2, unhealthy: 0 },
  agents: { registered: 4, enrolled: 3, revoked: 1, pending: 0 }, sessions: { by_state: { CONNECTED: 2, IDLE: 1, REVOKED: 1, EXPIRED: 1 }, connected: 3, expired: 1, revoked: 1 },
  enrollments: { pending: 1, enrolled: 3 }, revocations: { REVOCATION_ENFORCED: 2 },
  certificates: { summary: { valid: 3, expiring: 1, expired: 0, revoked: 1 }, alerts: [{ cert_id: 'c1', subject: 'edge-3', purpose: 'agent_client', state: 'expiring', days_remaining: 6 }] },
  recent_events: [
    { seq: 12, event_type: 'revocation.enforced', actor: 'lead', resource_kind: 'agent', resource_id: 'a4', result: 'success', occurred_at: NOW, campaign_id: 'c' },
    { seq: 11, event_type: 'heartbeat.rejected', actor: 'agent:a4', resource_kind: 'agent', resource_id: 'a4', result: 'denied', occurred_at: NOW - 60, campaign_id: 'c' },
  ],
  sources: 'COUNT queries over ro_* tables', scope: 'all campaigns in the workspace',
};
const AGENTS = {
  items: [
    { agent_id: 'a1', workspace_id: 'w1', campaign_id: 'c', asset_id: 'app1.example.com', controller_id: 'k1', endpoint_id: 'e1', agent_name: 'edge-1', agent_version: '1.0.0', hostname: 'host-1', operating_system: 'Linux', architecture: 'x86_64',
      enrollment_status: 'enrolled', registered_at: NOW - 9000, last_seen_at: NOW - 20, last_health_status: 'healthy', revoked_at: null, expiration_time: NOW + 86400 * 20, health: { state: 'online', reported: 'healthy', last_seen_at: NOW - 20 },
      certificate: { serial: 'abc', fingerprint: 'f', not_after: NOW + 86400 * 20, days_remaining: 20, state: 'valid' } },
    { agent_id: 'a2', workspace_id: 'w1', campaign_id: 'c', asset_id: 'app2.example.com', controller_id: 'k1', endpoint_id: null, agent_name: 'edge-2', agent_version: '1.0.0', hostname: 'host-2', operating_system: 'Windows', architecture: 'arm64',
      enrollment_status: 'enrolled', registered_at: NOW - 8000, last_seen_at: NOW - 900, last_health_status: 'degraded', revoked_at: null, expiration_time: NOW + 86400 * 6, health: { state: 'offline', reported: 'degraded', last_seen_at: NOW - 900 },
      certificate: { serial: 'def', fingerprint: 'g', not_after: NOW + 86400 * 6, days_remaining: 6, state: 'expiring' } },
  ],
  total: 2, limit: 15, offset: 0,
};

async function mock(page: Page) {
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    const ok = (json: unknown) => route.fulfill({ json });
    if (path.endsWith('/auth/me')) return ok({ user_id: 'e2e', username: 'e2e', role: 'admin', permissions: ['system:admin', 'agents:read', 'agents:operate', 'agents:admin'] });
    if (path.endsWith('/workspaces')) return ok({ workspaces: [{ workspace_id: 'w1', name: 'demo', created_at: 1 }], count: 1 });
    if (path.endsWith('/redteam/operations/overview')) return ok(OVERVIEW);
    if (path.endsWith('/redteam/agents')) return ok(AGENTS);
    if (path.endsWith('/platform-audit/permissions') || path.endsWith('/permissions')) return ok(['agents:read', 'agents:operate', 'agents:admin']);
    return ok({ items: [], total: 0, limit: 15, offset: 0 });
  });
}

test.describe('Operations control plane', () => {
  test.describe.configure({ retries: 2 });                // software-GL/containerised cold loads can stall; a real regression fails every attempt
  test.use({ viewport: { width: 1440, height: 1100 }, contextOptions: { reducedMotion: 'reduce' } });
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => { try { Object.defineProperty(Navigator.prototype, 'onLine', { get: () => true }); window.sessionStorage.setItem('ic.ws', 'w1'); } catch { /* ignore */ } });
    await mock(page);
  });
  const snap = { maxDiffPixelRatio: 0.03, animations: 'disabled' as const };

  test('overview shows counts from the API and the no-tasking notice', async ({ page }) => {
    await page.goto('/redteam-ops');
    await expect(page.getByRole('heading', { name: 'C2 Operations Control Plane' })).toBeVisible({ timeout: 30000 });
    await expect(page.getByText('No tasking').first()).toBeVisible();
    await expect(page.getByText('Controllers registered')).toBeVisible();
    await expect(page.getByText(/2 healthy · 1 degraded/)).toBeVisible();
    await expect(page.getByText('revocation.enforced').first()).toBeVisible();
    await page.waitForTimeout(800);
    await expect(page.locator('main, .content-inner').first()).toHaveScreenshot('redteam-ops-overview.png', snap);
  });

  test('agents tab lists derived health and certificate state', async ({ page }) => {
    await page.goto('/redteam-ops#agents');
    await expect(page.getByRole('row', { name: /edge-1/ }).getByText('online')).toBeVisible({ timeout: 30000 });
    await expect(page.getByRole('row', { name: /edge-2/ }).getByText('offline')).toBeVisible();
    await expect(page.getByRole('row', { name: /edge-2/ }).getByText('expiring')).toBeVisible();
    await page.waitForTimeout(800);
    await expect(page.locator('main, .content-inner').first()).toHaveScreenshot('redteam-ops-agents.png', snap);
  });
});
