/**
 * /agent-fleet (Phase 5): UI contract in a real browser with a MOCKED API (no backend needed). Payload shapes are the ones the real service returns (tests/agentfleet/test_api.py covers the real
 * endpoints). It checks that screens render what the API says, that the enrollment token is shown once, that the diagnostic form is generated only from a capability schema (no free-form command),
 * that request bodies contain only structured fields, and that administrator-only actions are hidden from an operator.
 */
import { expect, test, type Page } from '@playwright/test';

const NOW = 1_800_000_000;
const AGENT = { agent_id: 'ag1', workspace_id: 'w1', campaign_id: 'c1', asset_id: 'asset-1', controller_id: 'ct1', endpoint_id: 'ep1', agent_name: 'edge-01', agent_version: '1.0.0', hostname: 'edge-01.lab', operating_system: 'linux', architecture: 'x86_64', enrollment_status: 'enrolled', registered_at: NOW - 9000, last_seen_at: NOW - 30, last_health_status: 'healthy', revoked_at: null, expiration_time: NOW + 86400 * 20, health: { state: 'online', reported: 'healthy', last_seen_at: NOW - 30 }, certificate: { serial: 'ab', fingerprint: 'cd', not_after: NOW + 86400 * 20, days_remaining: 20, state: 'valid' }, fleet: { policy_id: 'p1', policy_version: 1, policy_valid_until: NOW + 86400 * 5, release_version: '1.0.0', platform: 'linux+container', last_sync_at: NOW - 20, update_status: null, update_detail: null, inventory_at: NOW - 3000, policy_state: 'applied' } };
const AGENT2 = { ...AGENT, agent_id: 'ag2', agent_name: 'edge-02', hostname: 'edge-02.lab', health: { state: 'offline', reported: null, last_seen_at: NOW - 99999 }, fleet: { ...AGENT.fleet, policy_state: 'expired' } };
const OVERVIEW = { agents: { total: 3, enrolled: 2, online: 1, offline: 1, degraded: 0, revoked: 1, never_seen: 0, by_health: { online: 1, offline: 1, revoked: 1 } }, enrollments_pending: 1, certificate_warnings: 0, certificate_warning_days: 14, update_failures: 0, deployments: { running: 1 }, policy_compliance: { enrolled: 2, with_valid_policy: 1, percent: 50 }, diagnostics: { succeeded: 4, queued: 1 }, sources: 'COUNT queries over ro_agents, cg_agent_certs, af_* tables; health is derived from observed heartbeats, never from registration' };
const CAP = (id: string, name: string, schema: object) => ({ capability_id: id, version: '1.0.0', name, description: `${name} (read-only)`, category: 'agent_self_test', platforms: ['linux', 'container'], limits: { timeout_seconds: 20, max_output_bytes: 16384 }, required_permissions: ['agents:operate'], expected_outputs: ['ok'], input_schema: schema, status: 'active', publisher_id: 'pub1', manifest_sha256: 'a'.repeat(64), registered_at: NOW - 100, revoked_at: null, revoke_reason: null, verification: { ok: true, problems: [] } });
const CAPS = [CAP('agent.self_test', 'Agent self-test', { type: 'object', additionalProperties: false, properties: {} }),
  CAP('host.config_posture', 'Configuration posture', { type: 'object', additionalProperties: false, required: ['checks'], properties: { checks: { type: 'array', items: { type: 'string', enum: ['ssh_root_login', 'kernel_aslr'] } } } }),
  CAP('net.reachability', 'Network reachability', { type: 'object', additionalProperties: false, required: ['host', 'port'], properties: { host: { type: 'string', maxLength: 253 }, port: { type: 'integer', minimum: 1, maximum: 65535 } } })];
const POLICY_BODY = { allowed_capabilities: [{ capability_id: 'agent.self_test', version: '1.0.0', manifest_sha256: 'a'.repeat(64) }], limits: { max_concurrent: 2, max_timeout_seconds: 60, max_output_bytes: 262144 }, intervals: { heartbeat_seconds: 60, sync_seconds: 60, inventory_seconds: 86400 }, network_allowlist: ['*.example.com'], config: { log_level: 'INFO', update_channel: 'stable', allow_downgrade: false, offline_grace_seconds: 0 } };
const POLICY = { policy_id: 'p1', campaign_id: 'c1', name: 'baseline', status: 'active', current_version: 1, created_by: 'lead', created_at: NOW - 5000, revoked_at: null, revoke_reason: null, active_assignments: 1 };
const TASK = { task_id: 't1', campaign_id: 'c1', agent_id: 'ag1', asset_id: 'asset-1', capability_id: 'agent.self_test', capability_version: '1.0.0', status: 'succeeded', requested_by: 'op', policy_id: 'p1', policy_version: 1, not_after: NOW + 600, created_at: NOW - 200, delivered_at: NOW - 190, ended_at: NOW - 180, cancel_requested_at: null, error: null, result_id: 'r1', correlation_id: 'corr-1', params: {}, authorization: { campaign: 'c1', scope: 'in scope', policy_version: 1, operator: 'op' }, result: { result_id: 'r1', status: 'succeeded', output: { identity_ok: true, key_file_private: true }, output_sha256: 'b'.repeat(64), evidence_artifact_id: 'art-12345678', received_at: NOW - 180 } };
const RELEASE = { release_id: 'rel1', version: '1.1.0', channel: 'stable', platform: 'linux', artifact_sha256: 'c'.repeat(64), artifact_size: 52000, min_agent_version: null, status: 'active', publisher_id: 'pub2', created_by: 'root', created_at: NOW - 400, revoked_at: null, revoke_reason: null, verification: { ok: true, problems: [] } };
const DEPLOY = { deployment_id: 'd1', name: 'rollout-1.1.0', version: '1.1.0', channel: 'stable', status: 'running', stage: 0, strategy: { stages: [10, 50, 100] }, counts: { applied: 1 }, campaign_id: 'c1', created_at: NOW - 300 };

type Opts = { perms: string[] };
async function mock(page: Page, calls: { method: string; path: string; body?: any }[], o: Opts) {
  let token = 0;
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    const ok = (json: unknown, status = 200) => route.fulfill({ status, json });
    let body: any = undefined;
    try { body = req.postDataJSON(); } catch { /* not json */ }
    calls.push({ method: req.method(), path, body });
    if (path.endsWith('/auth/me')) return ok({ user_id: 'e2e', username: 'e2e', role: 'admin', permissions: o.perms });
    if (path.endsWith('/workspaces')) return ok({ workspaces: [{ workspace_id: 'w1', name: 'demo', created_at: 1 }], count: 1 });
    if (path.endsWith('/permissions')) return ok(o.perms);
    if (path.endsWith('/agents/overview')) return ok(OVERVIEW);
    if (path.endsWith('/agents/health/summary')) return ok({ agents_enrolled: 2, stale_or_offline: [{ agent_id: 'ag2-xxxxxxxx', state: 'offline', last_seen_at: NOW - 99999 }], versions: { '1.0.0': 2 }, resources: { cpu_pct: { avg: 4.5, max: 9, samples: 1 }, mem_pct: null, disk_pct: null }, certificate_warnings: [{ agent_id: 'ag3-xxxxxxxx', days_remaining: 6 }], note: 'resource figures are what online agents reported in their last heartbeat; nothing is estimated' });
    if (path.endsWith('/agents/audit/verify')) return ok({ ok: true, checked: 77, first_bad_seq: null, reason: null });
    if (path.endsWith('/agents/audit')) return ok({ items: [{ seq: 5, event_id: 'e5', campaign_id: 'c1', event_type: 'fleet.diagnostic.succeeded', actor: 'agent:ag1', resource_kind: 'task', resource_id: 't1-xxxxxxxx', result: 'success', occurred_at: NOW, correlation_id: 'corr-xxxxxxxxxx', entry_hash: 'f'.repeat(64), payload: { capability_id: 'agent.self_test' } }], total: 1, limit: 50, offset: 0 });
    if (path.endsWith('/agents/ag1/inventory')) return ok({ agent_id: 'ag1', snapshots: { os: { collected_at: NOW - 3000, received_at: NOW - 2990, sha256: 'd'.repeat(64), data: { os_name: 'Debian GNU/Linux', kernel: '6.1.0' } }, software: null }, last_report: {}, note: 'inventory is only what the agent reported; an empty snapshot means none has been collected yet' });
    if (path.endsWith('/agents/ag1')) return ok({ ...AGENT, last_report: { health_status: 'healthy' }, enrollment_history: [], certificates: [], recent_sessions: [], revocations: [], policy: { policy_id: 'p1', name: 'baseline', status: 'active', current_version: 1, assigned_version: 1, assignment: 'campaign' }, recent_tasks: [{ task_id: 't1', capability_id: 'agent.self_test', capability_version: '1.0.0', status: 'succeeded', created_at: NOW - 200, ended_at: NOW - 180, error: null }], updates: [] });
    if (path.endsWith('/agents/ag1/revoke')) return ok({ revocation_id: 'rv1', state: 'REVOCATION_ENFORCED' });
    if (path.endsWith('/agents/enrollment/requests') && req.method() === 'POST') { token++; return ok({ enrollment_id: 'en1', agent_id: 'ag-new', enrollment_token: `tok-ONE-TIME-${token}`, expires_at: NOW + 3600, status: 'pending' }, 201); }
    if (path.endsWith('/agents/enrollment/requests')) return ok({ items: [{ enrollment_id: 'en0', workspace_id: 'w1', campaign_id: 'c1', controller_id: 'ct1', endpoint_id: 'ep1', asset_id: 'asset-9', agent_id: 'ag9', agent_name: 'pending-agent', status: 'pending', expires_at: NOW + 600, requested_by: 'lead', created_at: NOW - 60, enrolled_at: null, revoked_at: null, revoke_reason: null, remote_addr: null, scope_decision: {} }], total: 1, limit: 20, offset: 0 });
    if (path.endsWith('/agents/publishers')) return ok({ items: [{ publisher_id: 'pub1', name: 'cap-pub', purpose: 'capability', key_fingerprint: 'ab'.repeat(16), status: 'trusted', created_by: 'root', created_at: NOW, revoked_at: null, revoke_reason: null }, { publisher_id: 'pub2', name: 'rel-pub', purpose: 'release', key_fingerprint: 'cd'.repeat(16), status: 'trusted', created_at: NOW, created_by: 'root', revoked_at: null, revoke_reason: null }] });
    if (path.endsWith('/agents/capabilities') && req.method() === 'GET') return ok({ items: CAPS, total: 3, catalog: CAPS.map((c) => c.capability_id) });
    if (path.endsWith('/agents/policies') && req.method() === 'POST') return ok({ ...POLICY, policy_id: 'p2', name: body?.name ?? 'new' }, 201);
    if (path.endsWith('/agents/policies/p1/assign')) return ok({ assignment_id: 'as1', policy_id: 'p1', version: 1 });
    if (path.endsWith('/agents/policies/p1')) return ok({ ...POLICY, versions: [{ version: 1, valid_from: NOW - 5000, valid_until: NOW + 86400 * 5, created_by: 'lead', created_at: NOW - 5000, body_sha256: 'e'.repeat(64), body: POLICY_BODY, expired: false }], assignments: [{ assignment_id: 'as0', version: 1, campaign_id: 'c1', agent_id: null, status: 'active', assigned_by: 'lead', assigned_at: NOW - 4000, revoked_at: null }] });
    if (path.endsWith('/agents/policies')) return ok({ items: [POLICY], total: 1, limit: 20, offset: 0 });
    if (path.endsWith('/agents/diagnostics') && req.method() === 'POST') return ok({ ...TASK, task_id: 't2', status: 'queued', result: undefined, result_id: null, capability_id: body.capability_id, params: body.params }, 201);
    if (path.endsWith('/agents/diagnostics/t1') || path.endsWith('/agents/diagnostics/t2')) return ok(path.endsWith('t2') ? { ...TASK, task_id: 't2', status: 'queued', result: undefined, result_id: null } : TASK);
    if (path.endsWith('/agents/diagnostics')) return ok({ items: [TASK], total: 1, limit: 25, offset: 0 });
    if (path.endsWith('/agents/updates')) return ok({ releases: { items: [RELEASE], total: 1, limit: 50, offset: 0 }, deployments: { items: [DEPLOY], total: 1, limit: 50, offset: 0 } });
    if (path.endsWith('/agents/deployments/d1/promote')) return ok({ ...DEPLOY, stage: 1 });
    if (path.endsWith('/agents/deployments/d1/rollback')) return ok({ ...DEPLOY, status: 'rolled_back' });
    if (path.endsWith('/agents/deployments/d1')) return ok({ ...DEPLOY, release: RELEASE, targets: [{ agent_id: 'ag1-xxxxxxxx', stage: 0, status: 'applied', detail: 'staged 1.1.0', updated_at: NOW }], created_by: 'root', updated_at: NOW });
    if (path.endsWith('/agents')) return ok({ items: [AGENT, AGENT2], total: 2, limit: 25, offset: 0 });
    if (path.endsWith('/campaigns')) return ok({ items: [{ campaign_id: 'c1', name: 'Q4 external', status: 'active', created_by: 'lead', created_at: 1, updated_at: 1, starts_at: null, expires_at: null }] });
    if (path.endsWith('/redteam/controllers')) return ok({ items: [{ controller_id: 'ct1', controller_name: 'ctl-1' }], total: 1, limit: 100, offset: 0 });
    if (path.endsWith('/redteam/endpoints')) return ok({ items: [{ endpoint_id: 'ep1', endpoint_name: 'ep-1' }], total: 1, limit: 100, offset: 0 });
    return ok({ items: [], total: 0, limit: 15, offset: 0 });
  });
}

const ADMIN = ['system:admin', 'agents:read', 'agents:operate', 'agents:admin', 'campaign:read', 'audits:read'];
const OPERATOR = ['agents:read', 'agents:operate', 'campaign:read'];

test.describe('Agent fleet', () => {
  test.describe.configure({ retries: 2 });
  test.use({ viewport: { width: 1440, height: 1100 }, contextOptions: { reducedMotion: 'reduce' } });
  let calls: { method: string; path: string; body?: any }[] = [];
  const setup = async (page: Page, perms = ADMIN) => {
    calls = [];
    await page.addInitScript(() => { try { Object.defineProperty(Navigator.prototype, 'onLine', { get: () => true }); window.sessionStorage.setItem('ic.ws', 'w1'); } catch { /* ignore */ } });
    await mock(page, calls, { perms });
  };

  test('overview shows counts from the API and states that health is observed, not assumed', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet');
    await expect(page.getByRole('heading', { name: 'Agent Fleet' })).toBeVisible({ timeout: 30000 });
    await expect(page.getByText('Enrolled agents').first()).toBeVisible();
    await expect(page.getByText('50%')).toBeVisible();
    await expect(page.getByText(/1 of 2 enrolled agents hold a valid signed policy/)).toBeVisible();
    await expect(page.getByText(/never from registration/)).toBeVisible();
    await expect(page.getByText(/No shell, no scripts, no arbitrary tasking/)).toBeVisible();
  });

  test('fleet list filters and the detail drawer shows policy, diagnostics and reported inventory', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#fleet');
    await expect(page.getByRole('button', { name: 'edge-01' })).toBeVisible({ timeout: 30000 });
    await expect(page.getByRole('button', { name: 'edge-02' })).toBeVisible();
    await page.getByLabel('Filter health').selectOption('offline');
    expect(calls.some((c) => c.path.endsWith('/agents') && c.method === 'GET')).toBeTruthy();
    await page.getByRole('button', { name: 'edge-01' }).click();
    const dlg = page.getByRole('dialog', { name: /Agent edge-01/ });
    await expect(dlg.getByText(/baseline v1/)).toBeVisible();
    await expect(dlg.getByText('agent.self_test@1.0.0')).toBeVisible();
    await expect(dlg.getByText(/Debian GNU\/Linux/)).toBeVisible();
    await expect(dlg.getByText(/only what the agent reported/)).toBeVisible();
    await dlg.getByRole('button', { name: 'Revoke agent' }).click();
    await dlg.getByLabel('Revoke agent reason').fill('decommissioned');
    await dlg.getByRole('button', { name: /Confirm revoke agent/i }).click();
    await expect.poll(() => calls.some((c) => c.path.endsWith('/agents/ag1/revoke') && c.body?.reason === 'decommissioned')).toBeTruthy();
  });

  test('enrollment token is shown once and then removed', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#enrollment');
    await expect(page.getByText('Enroll an agent')).toBeVisible({ timeout: 30000 });
    await page.getByLabel('Enrollment campaign').selectOption('c1');
    await page.getByLabel('Enrollment controller').selectOption('ct1');
    await page.getByLabel('Enrollment asset').fill('asset-7');
    await page.getByLabel('Enrollment agent name').fill('edge-07');
    await page.getByRole('button', { name: 'Issue one-time token' }).click();
    await expect(page.getByTestId('enrollment-token')).toHaveText('tok-ONE-TIME-1');
    await expect(page.getByText(/Shown once/)).toBeVisible();
    const post = calls.find((c) => c.method === 'POST' && c.path.endsWith('/agents/enrollment/requests'))!;
    expect(post.body).toMatchObject({ campaign_id: 'c1', controller_id: 'ct1', asset_id: 'asset-7', agent_name: 'edge-07' });
    await page.getByRole('button', { name: /I have copied it/ }).click();
    await expect(page.getByTestId('enrollment-token')).toHaveCount(0);
    expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))).not.toContain('tok-ONE-TIME');
  });

  test('policy form offers only registered capabilities and sends structured fields only', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#policies');
    await expect(page.getByLabel('Allow agent.self_test')).toBeVisible({ timeout: 30000 });
    await page.getByLabel('Policy campaign').selectOption('c1');
    await page.getByLabel('Policy name').fill('lab-policy');
    await page.getByLabel('Allow agent.self_test').check();
    await page.getByLabel('Network allowlist').fill('*.example.com 10.0.0.0/24:443');
    await page.getByRole('button', { name: 'Create policy' }).click();
    await expect.poll(() => calls.some((c) => c.method === 'POST' && c.path.endsWith('/agents/policies'))).toBeTruthy();
    const b = calls.find((c) => c.method === 'POST' && c.path.endsWith('/agents/policies'))!.body;
    expect(b.name).toBe('lab-policy');
    expect(b.body.allowed_capabilities).toEqual([{ capability_id: 'agent.self_test', version: '1.0.0' }]);
    expect(b.body.network_allowlist).toEqual(['*.example.com', '10.0.0.0/24:443']);
    expect(JSON.stringify(b)).not.toMatch(/command|script|shell/i);
    await page.getByRole('button', { name: 'baseline' }).click();
    const dlg = page.getByRole('dialog', { name: /Policy baseline/ });
    await expect(dlg.getByRole('cell', { name: /whole campaign/ })).toBeVisible();
    await expect(dlg.getByText(/Versions \(immutable\)/)).toBeVisible();
  });

  test('capability registry shows signature state and the exact input schema', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#capabilities');
    await expect(page.getByRole('button', { name: 'net.reachability' })).toBeVisible({ timeout: 30000 });
    await expect(page.getByRole('cell', { name: 'cap-pub' })).toBeVisible();
    await page.getByRole('button', { name: 'net.reachability' }).click();
    const dlg = page.getByRole('dialog', { name: /net\.reachability/ });
    await expect(dlg.getByText(/the only parameters it accepts/)).toBeVisible();
    await expect(dlg.getByText(/"additionalProperties": false/)).toBeVisible();
  });

  test('diagnostic form is generated from the capability schema: no free-form command field exists', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#diagnostics');
    await expect(page.getByLabel('Diagnostic agent')).toBeVisible({ timeout: 30000 });
    await page.getByLabel('Diagnostic agent').selectOption('ag1');
    await page.getByLabel('Diagnostic capability').selectOption('host.config_posture@1.0.0');
    await expect(page.getByLabel('checks ssh_root_login')).toBeVisible();
    for (const name of ['command', 'script', 'path', 'shell', 'args']) await expect(page.getByLabel(new RegExp(`^${name}$`, 'i'))).toHaveCount(0);
    await page.getByLabel('checks ssh_root_login').check();
    await page.getByRole('button', { name: 'Request diagnostic' }).click();
    await expect.poll(() => calls.some((c) => c.method === 'POST' && c.path.endsWith('/agents/diagnostics'))).toBeTruthy();
    const b = calls.find((c) => c.method === 'POST' && c.path.endsWith('/agents/diagnostics'))!.body;
    expect(b).toMatchObject({ agent_id: 'ag1', capability_id: 'host.config_posture', version: '1.0.0', params: { checks: ['ssh_root_login'] } });
    await page.getByLabel('Diagnostic capability').selectOption('net.reachability@1.0.0');
    await expect(page.getByLabel('host')).toBeVisible();
    await expect(page.getByLabel('port')).toBeVisible();
  });

  test('a completed diagnostic shows its recorded authorization and the agent-signed result stored as evidence', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#diagnostics');
    await page.getByRole('button', { name: 'Details' }).first().click({ timeout: 30000 });
    const dlg = page.getByRole('dialog', { name: /Diagnostic t1/ });
    await expect(dlg.getByText(/Authorization recorded at request time/)).toBeVisible();
    await expect(dlg.getByText(/Result \(signed by the agent\)/)).toBeVisible();
    await expect(dlg.getByText(/stored as evidence art-12345/)).toBeVisible();
    await expect(dlg.getByText('"identity_ok": true')).toBeVisible();
  });

  test('updates: signed releases, staged deployment promote and rollback with a reason', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#updates');
    await expect(page.getByText('1.1.0').first()).toBeVisible({ timeout: 30000 });
    await expect(page.getByText(/signed by a trusted release publisher/)).toBeVisible();
    await page.getByRole('button', { name: 'rollout-1.1.0' }).click();
    const dlg = page.getByRole('dialog', { name: /Deployment rollout-1\.1\.0/ });
    await expect(dlg.getByText(/Promotion is refused until every target of the current stage reports applied/)).toBeVisible();
    await dlg.getByRole('button', { name: 'Promote to next stage' }).click();
    await dlg.getByLabel('Promote to next stage reason').fill('stage verified');
    await dlg.getByRole('button', { name: /Confirm promote to next stage/i }).click();
    await expect.poll(() => calls.some((c) => c.path.endsWith('/deployments/d1/promote') && c.body?.reason === 'stage verified')).toBeTruthy();
    await dlg.getByRole('button', { name: 'Roll back' }).click();
    await dlg.getByLabel('Roll back reason').fill('regression');
    await dlg.getByRole('button', { name: /Confirm roll back/i }).click();
    await expect.poll(() => calls.some((c) => c.path.endsWith('/deployments/d1/rollback') && c.body?.reason === 'regression')).toBeTruthy();
  });

  test('health and audit screens render, and audit verification reports the chain', async ({ page }) => {
    await setup(page);
    await page.goto('/agent-fleet#health');
    await expect(page.getByText(/nothing is estimated/)).toBeVisible({ timeout: 30000 });
    await expect(page.getByText('4.5%')).toBeVisible();
    await expect(page.getByText(/6/).first()).toBeVisible();
    await page.goto('/agent-fleet#audit');
    await expect(page.getByRole('button', { name: 'fleet.diagnostic.succeeded' })).toBeVisible({ timeout: 30000 });
    await page.getByRole('button', { name: 'Verify audit chain' }).click();
    await expect(page.getByText(/77 events, chain intact/)).toBeVisible();
  });

  test('an operator without agents:admin sees no administrator actions', async ({ page }) => {
    await setup(page, OPERATOR);
    await page.goto('/agent-fleet#policies');
    await expect(page.getByText(/Defining policy needs agents:admin/)).toBeVisible({ timeout: 30000 });
    await expect(page.getByRole('button', { name: 'Create policy' })).toHaveCount(0);
    await page.goto('/agent-fleet#capabilities');
    await expect(page.getByText(/Trusting a publisher needs agents:admin/)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Trust this publisher' })).toHaveCount(0);
    await page.goto('/agent-fleet#updates');
    await expect(page.getByText(/Registering releases needs agents:admin/)).toBeVisible();
    await page.goto('/agent-fleet#diagnostics');
    await expect(page.getByLabel('Diagnostic agent')).toBeVisible();                       // operators may still request diagnostics
  });
});
