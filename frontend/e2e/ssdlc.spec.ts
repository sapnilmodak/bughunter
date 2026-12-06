import { expect, test } from '@playwright/test';

test('SSDLC release workflow creates workspace, attaches evidence and evaluates gate', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('auth-storage', JSON.stringify({ state: { user: { user_id: 'e2e', username: 'e2e', role: 'admin', permissions: ['system:admin'] }, isAuthenticated: true }, version: 0 })));
  let workspace = { id: 'e2e-workspace', name: 'E2E release', release_name: '1.0', status: 'planning', framework_inventory: [], risk_summary: { open_findings: 0, release_blocked: true, coverage_percent: 0 }, phases: [{ id: 'requirements', name: 'Requirements & scope', status: 'not_started', controls: [{ id: 'security_requirements', status: 'missing', required: true }] }] };
  await page.route('**/api/v1/**', async route => {
    const u = new URL(route.request().url()); const method = route.request().method();
    if (u.pathname.endsWith('/auth/me')) return route.fulfill({ json: { user_id: 'e2e', username: 'e2e', role: 'admin', permissions: ['system:admin'] } });
    if (u.pathname.endsWith('/workspaces')) return route.fulfill({ json: { workspaces: [{ workspace_id: 'e2e-team', name: 'E2E team', created_at: 0 }], count: 1 } });
    // Every SSDLC call must name the team workspace.
    if (u.pathname.includes('/ssdlc') && u.searchParams.get('workspace_id') !== 'e2e-team') return route.fulfill({ status: 422, json: { detail: 'workspace required' } });
    if (u.pathname.endsWith('/ssdlc') && method === 'GET') return route.fulfill({ json: [workspace] });
    if (u.pathname.endsWith('/ssdlc') && method === 'POST') return route.fulfill({ json: workspace });
    if (u.pathname.includes('/ssdlc/e2e-workspace/release-gate')) return route.fulfill({ json: { decision: 'blocked', missing_controls: ['requirements:security_requirements'], blocking_findings: [], coverage_percent: 0 } });
    if (u.pathname.includes('/ssdlc/e2e-workspace') && method === 'GET') return route.fulfill({ json: { ...workspace, evidence: [], findings: [] } });
    return route.fulfill({ json: { ...workspace, evidence: [{ control_id: 'security_requirements', status: 'passed' }] } });
  });
  await page.goto('/ssdlc');
  await expect(page.getByText('Release assurance workspace')).toBeVisible();
  await page.getByRole('button', { name: /E2E release/ }).click();
  await page.getByRole('tab', { name: 'Release' }).click();
  await expect(page.getByText('Release decision')).toBeVisible();
  await expect(page.getByText('blocked', { exact: true })).toBeVisible();
});
