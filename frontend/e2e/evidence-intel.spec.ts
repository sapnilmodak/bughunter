/**
 * /evidence-intel (Phase 4E): UI contract in a real browser with a MOCKED API (no backend needed). Payload shapes are the ones the real service returns (tests/evidence_intel/test_api.py
 * covers the real endpoints). It checks that the screens render what the API says, that unproven checks are shown as unproven, that replay controls only call the cursor/state
 * endpoints, and that nothing implies a path was proven.
 */
import { expect, test, type Page } from '@playwright/test';

const NOW = 1_800_000_000;
const ART = { artifact_id: 'a1', name: 'tls-handshake.json', kind: 'scan_output', campaign_id: 'c1', created_at: NOW - 500, status: 'active', retain_until: NOW + 86400 * 30, latest_version: 1, sha256: 'ab12'.repeat(16), size_bytes: 2048, media_type: 'application/json', integrity_status: 'STORAGE_POLICY_UNVERIFIED', retention_state: 'retained', legal_hold: false };
const OVERVIEW = {
  artifacts: { active: 7, deleted: 1, bytes: 5_242_880, by_kind: { scan_output: 5, log: 2 } }, integrity: { live_artifacts: 7, ever_verified: 5, never_verified: 2, latest_by_status: { VERIFIED: 3, STORAGE_POLICY_UNVERIFIED: 2 }, failed: 2 },
  verified: 3, failed_integrity: 2, pending_verification: 2, legal_holds_active: 1, evidence_coverage: { findings: 10, findings_with_evidence: 4, artifacts_linked_to_findings: 5 }, replay: { campaigns: 3, campaigns_with_events: 2 },
  exports: { done: 2, queued: 1 }, checkpoints: { count: 4, last_at: NOW - 60, anchor: { kind: 'dir', configured: true, independent: false } }, storage: { backend: 's3', immutability_enforced: true }, sources: 'COUNT/SUM queries over cg_* and ei_* tables',
};
const DETAIL = {
  artifact_id: 'a1', name: 'tls-handshake.json', kind: 'scan_output', campaign_id: 'c1', created_by: 'op', created_at: NOW - 500,
  versions: [{ version: 1, sha256: ART.sha256, size_bytes: 2048, media_type: 'application/json', storage_backend: 's3', lock_mode: 'COMPLIANCE', created_by: 'op', created_at: NOW - 500 }],
  state: { status: 'active', retain_until: NOW + 86400 * 30, deleted_at: null }, links: [{ entity_kind: 'finding', entity_id: 'f1' }], legal_holds: [], last_verification: { verification_id: 'v1', status: 'STORAGE_POLICY_UNVERIFIED', created_at: NOW - 100 },
  manifests: [{ version: 1, at_ingestion: 1, key_id: 'k1', created_at: NOW - 500 }], validation_results: [{ result_id: 'r1', module_id: 'tls-check', module_version: '1.0.0', status: 'VALIDATED', verification_level: 'verified_non_destructive', confidence: 'high', finding_id: 'f1', asset_id: 'h1', ended_at: NOW - 500 }],
  graph_links: [{ analysis_id: 'an1', path_id: 'p1', element_kind: 'edge', element_id: 'p1#0', state: 'VALIDATED' }], derived_from: [], storage: { backend: 'local', immutability_enforced: false, object: null },
};
const INTEGRITY = { items: [{ verification_id: 'v1', artifact_id: 'a1', status: 'STORAGE_POLICY_UNVERIFIED', verified_by: 'op', created_at: NOW - 100, checks: { availability: { ok: true }, digest: { ok: true }, manifest: { ok: true }, storage_policy: { ok: false, problems: ["storage backend 'local' does not enforce write-once retention"] }, checkpoint: { ok: null, status: 'UNANCHORED' } } }] };
const STEP = (i: number, state: string, label: string, extra: object = {}) => ({ index: i, label, kind: 'vuln', from: { state: ['reach', `n${i}`], name: `host-${i}` }, to: { state: ['reach', `n${i + 1}`], name: `host-${i + 1}` }, state, phase3_state: 'HYPOTHETICAL', evidence_verification: 'MISSING', confidence: null, links: [], evidence: { results: [], artifacts: [], findings: [] }, missing_evidence: ['no validation result is linked to this step'], unverified_assumptions: [], ...extra });
const PATH = {
  analysis_id: 'an1', path_id: 'p1', entry: { kind: 'external_discovery', label: 'internet' }, objective: 'compromise app', chain_proven: false, summary: { by_state: { VALIDATED: 1, HYPOTHETICAL: 1 }, total_steps: 2, steps_with_validation: 1, has_disproven_step: false },
  note: 'Each state describes ONE step. A path is a conjunction of steps; checking individual steps (even all of them) does not prove the path, because the chain was never executed end to end.',
  steps: [STEP(0, 'VALIDATED', 'exploit nginx', { links: [{ link_id: 'l1', state: 'VALIDATED', result_id: 'r1', artifact_id: 'a1', finding_id: 'f1', confidence: 'high', methodology: 'verified_non_destructive', module_ref: 'tls-check@1.0.0', observed_at: NOW, linked_by: 'op' }], evidence: { results: [], artifacts: [{ artifact_id: 'a1', name: 'tls-handshake.json', sha256: ART.sha256, last_verification: 'VERIFIED' }], findings: [{ finding_id: 'f1', title: 'old nginx', severity: 'high', verification_status: 'confirmed' }] }, missing_evidence: [] }), STEP(1, 'HYPOTHETICAL', 'lateral movement')],
  missing_evidence: [{ step: 1, gap: 'no validation result is linked to this step' }],
  business_impact: { level: 'critical', kind: 'potential business impact if compromised (not a loss estimate)', inputs: { criticality: 'critical' }, evidence_strength: { findings_with_validated_result: 1 }, formula: 'impact_level = criticality(asset) raised by one level if classification is sensitive. No monetary value is computed.', calculation: ['criticality = critical (index 3)'], missing_inputs: ['exposure', 'business_service_dependency'] },
};
const REPLAY = { replay_id: 'r1', campaign_id: 'c1', created_by: 'e2e', created_at: NOW, filters: {}, position: 0, total_events: 12, integrity: { campaign: { ok: true }, validation: { ok: true }, operations: { ok: true, present: false } }, re_executed_nothing: true };
const EVENTS = Array.from({ length: 12 }, (_, i) => ({ position: i + 1, source: i % 3 === 0 ? 'validation' : 'campaign', seq: i + 1, event_id: `e${i}`, type: i === 5 ? 'plan.approved' : 'scope.added', actor: i === 5 ? 'appr1' : 'lead', at: NOW + i, result: 'success', resource: null, correlation_id: `corr-${i}-xxxxxxxx`, entry_hash: 'f'.repeat(64), payload: { i } }));

async function mock(page: Page, calls: string[]) {
  let replay = { ...REPLAY };
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    const ok = (json: unknown) => route.fulfill({ json });
    calls.push(`${req.method()} ${path}`);
    if (path.endsWith('/auth/me')) return ok({ user_id: 'e2e', username: 'e2e', role: 'admin', permissions: ['system:admin', 'evidence:read', 'evidence:write', 'evidence:export', 'evidence:admin', 'campaign:read', 'audits:read'] });
    if (path.endsWith('/workspaces')) return ok({ workspaces: [{ workspace_id: 'w1', name: 'demo', created_at: 1 }], count: 1 });
    if (path.endsWith('/permissions')) return ok(['evidence:read', 'evidence:write', 'evidence:export', 'evidence:admin', 'campaign:read', 'audits:read']);
    if (path.endsWith('/evidence/overview')) return ok(OVERVIEW);
    if (path.endsWith('/evidence/integrity/summary')) return ok({ ...OVERVIEW.integrity, checkpoints: { status: 'UNANCHORED' } });
    if (path.endsWith('/evidence/custody/summary')) return ok({ chain: { ok: true, checked: 42, first_bad_seq: null, reason: null }, by_action: { created: 7, ingested: 7, verified: 9 }, checkpoints: 'VERIFIED', recent: [{ seq: 42, event_id: 'x', artifact_id: 'a1', version: 1, action: 'verified', actor: 'op', occurred_at: NOW, correlation_id: 'corr-1-aaaaaaaa', sha256: ART.sha256, prev_hash: 'a'.repeat(64), entry_hash: 'b'.repeat(64), detail: { status: 'VERIFIED' } }] });
    if (path.endsWith('/evidence/artifacts') && req.method() === 'GET') return ok({ items: [ART], total: 1, limit: 25, offset: 0 });
    if (path.endsWith('/evidence/artifacts/a1')) return ok(DETAIL);
    if (path.endsWith('/artifacts/a1/manifest')) return ok({ manifest: { evidence_id: 'a1', sha256: ART.sha256, source_system: 'scanner' }, body_sha256: 'c'.repeat(64), signature: 's', key_id: 'k1', signature_valid: true, signature_note: 'ok', created_at: NOW, at_ingestion: true });
    if (path.endsWith('/artifacts/a1/integrity')) return ok(INTEGRITY);
    if (path.endsWith('/artifacts/a1/custody')) return ok({ integrity: { ok: true, reason: null }, events: [{ seq: 1, event_id: 'ev', artifact_id: 'a1', version: 1, action: 'created', actor: 'op', occurred_at: NOW, correlation_id: 'corr-xxxxxxxx', sha256: ART.sha256, prev_hash: null, entry_hash: 'd'.repeat(64), detail: {} }] });
    if (path.endsWith('/evidence/checkpoints/verify')) return ok({ status: 'UNANCHORED', checkpoints: 1, problems: [], anchor: { kind: 'none', configured: false, independent: false }, limitation: 'checkpoints are signed and chained in the database only; without an external anchor a party that controls the database and the signing key can forge a consistent history' });
    if (path.endsWith('/evidence/checkpoints')) return ok({ items: [{ checkpoint_id: 'cp1', checkpoint_seq: 1, created_at: NOW, key_id: 'k1abcdef', anchor_status: 'unanchored', anchor_ref: null, body_sha256: 'e'.repeat(64), created_by: 'system', heads: { custody: { seq: 42 } } }], total: 1, limit: 50, offset: 0, anchor: { kind: 'none' } });
    if (path.endsWith('/evidence/retention/policies')) return ok({ items: [{ policy_id: 'pol1', name: 'seven-years', retain_days: 2555, description: 'regulatory', created_by: 'admin', created_at: NOW }], report: { active: 7, deleted: 1, retained: 7, past_retention: 0, on_hold: 1, expiring_30d: 2, no_retention: 0, open_holds: 1, storage: { backend: 'local', immutability_enforced: false } } });
    if (path.endsWith('/evidence/integrity/verify-all')) return ok({ checked: 7, by_status: { STORAGE_POLICY_UNVERIFIED: 7 }, not_verified: [], checkpoint_status: 'UNANCHORED', custody_chain_ok: true });
    if (path.endsWith('/evidence/exports') && req.method() === 'POST') return route.fulfill({ status: 202, json: { export_id: 'x2', status: 'queued', attempts: 0, include_content: true, requested_by: 'e2e', created_at: NOW, expires_at: NOW + 86400, verification: null } });
    if (path.endsWith('/evidence/exports')) return ok({ items: [{ export_id: 'x1', campaign_id: 'c1', artifact_ids: null, include_content: true, status: 'done', requested_by: 'e2e', size_bytes: 91234, file_sha256: '9'.repeat(64), manifest_id: 'm1', error: null, attempts: 1, created_at: NOW - 500, started_at: NOW - 490, completed_at: NOW - 480, expires_at: NOW + 86400, verification: { ok: true, integrity_by_status: { STORAGE_POLICY_UNVERIFIED: 3 }, offline_verification: { package_signature_valid: true, files_ok: true }, artifacts: 3 } }], total: 1, limit: 20, offset: 0 });
    if (path.endsWith('/campaigns')) return ok({ items: [{ campaign_id: 'c1', name: 'Q4 external', status: 'active', created_by: 'lead', created_at: 1, updated_at: 1, starts_at: null, expires_at: null }] });
    if (path.endsWith('/attack-graph/paths/p1/evidence')) return ok(PATH);
    if (path.includes('/attack-graph/edges/')) return ok({ element_kind: 'edge', element_id: 'p1#0', state: 'VALIDATED', links: [{}], evidence: { results: [], artifacts: [], findings: [] }, missing_evidence: [] });
    if (path.endsWith('/redteam/campaigns/c1/replay')) { replay = { ...REPLAY }; return route.fulfill({ status: 201, json: replay }); }
    if (path.endsWith('/redteam/campaigns/c1/snapshots')) return ok({ items: [] });
    if (path.endsWith('/redteam/replays/r1/move')) { const b = req.postDataJSON() as { step?: number; position?: number }; replay = { ...replay, position: b.position !== undefined ? b.position : Math.max(0, Math.min(12, replay.position + (b.step ?? 0))) }; return ok(replay); }
    if (path.endsWith('/redteam/replays/r1/state')) return ok({ campaign_id: 'c1', position: replay.position, total_events: 12, as_of: NOW, state: { campaign: { status: 'active', scope: {}, members: {}, approvals: {}, evidence: [], findings: [] }, validation: { plans: { p: { status: 'approved' } }, results: {} }, operations: { controllers: {}, sessions: {}, agents: {} }, graph: { links: 0 } }, state_digest: '1'.repeat(64), deterministic: true, snapshot_used: null, snapshot_problem: null, trusted: true, integrity: replay.integrity });
    if (path.endsWith('/redteam/replays/r1/timeline')) return ok({ replay_id: 'r1', filters: {}, total: 12, limit: 100, offset: 0, position: replay.position, trusted: true, note: 'filters narrow this list only', items: EVENTS });
    return ok({ items: [], total: 0, limit: 15, offset: 0 });
  });
}

test.describe('Evidence intelligence', () => {
  test.describe.configure({ retries: 2 });
  test.use({ viewport: { width: 1440, height: 1100 }, contextOptions: { reducedMotion: 'reduce' } });
  let calls: string[] = [];
  test.beforeEach(async ({ page }) => {
    calls = [];
    await page.addInitScript(() => { try { Object.defineProperty(Navigator.prototype, 'onLine', { get: () => true }); window.sessionStorage.setItem('ic.ws', 'w1'); } catch { /* ignore */ } });
    await mock(page, calls);
  });

  test('overview shows stored counts and is honest about the anchor and storage', async ({ page }) => {
    await page.goto('/evidence-intel');
    await expect(page.getByRole('heading', { name: 'Evidence Intelligence' })).toBeVisible({ timeout: 30000 });
    await expect(page.getByText('Evidence artifacts').first()).toBeVisible();
    await expect(page.getByText(/5\.0 MB stored/)).toBeVisible();
    await expect(page.getByText(/2 latest results are not VERIFIED/)).toBeVisible();
    await expect(page.getByText(/not independent of this host/)).toBeVisible();
    await expect(page.getByText(/Replay executes nothing/)).toBeVisible();
    await expect(page.getByText(/2 of 3 have recorded events/)).toBeVisible();
  });

  test('explorer lists evidence and the detail drawer shows manifest, integrity with unproven checks, and custody', async ({ page }) => {
    await page.goto('/evidence-intel#explorer');
    await expect(page.getByRole('button', { name: 'tls-handshake.json' })).toBeVisible({ timeout: 30000 });
    await expect(page.getByText('storage policy unverified').first()).toBeVisible();
    await page.getByRole('button', { name: 'tls-handshake.json' }).click();
    const dlg = page.getByRole('dialog', { name: 'tls-handshake.json' });
    await expect(dlg.getByText(/does not enforce write-once retention/)).toBeVisible();
    await dlg.getByRole('tab', { name: 'Manifest' }).click();
    await expect(dlg.getByText(/produced at ingestion/)).toBeVisible();
    await dlg.getByRole('tab', { name: 'Integrity' }).click();
    await expect(dlg.getByText('not run')).toBeVisible();                                   // the unanchored checkpoint check is shown as NOT RUN, never as a pass
    await dlg.getByRole('tab', { name: 'Custody' }).click();
    await expect(dlg.getByText('created').first()).toBeVisible();
    await dlg.getByRole('tab', { name: 'Relationships' }).click();
    await expect(dlg.getByText('tls-check 1.0.0')).toBeVisible();
    await dlg.getByRole('tab', { name: 'Retention' }).click();
    await expect(dlg.getByRole('button', { name: 'Place legal hold' })).toBeVisible();
  });

  test('integrity center states the anchor limitation and verify-all reports by status', async ({ page }) => {
    await page.goto('/evidence-intel#integrity');
    await expect(page.getByText(/without an external anchor a party that controls the database/)).toBeVisible({ timeout: 30000 });
    await page.getByRole('button', { name: 'Verify all' }).click();
    await expect(page.getByText(/Checked 7: 7 storage policy unverified/)).toBeVisible();
    await expect(page.getByText('seven-years')).toBeVisible();
  });

  test('path inspector marks one step validated and never claims the path is proven', async ({ page }) => {
    await page.goto('/evidence-intel#paths');
    await page.getByLabel('Analysis id').fill('an1');
    await page.getByLabel('Path id').fill('p1');
    await page.getByRole('button', { name: 'Inspect' }).click();
    await expect(page.getByText(/Chain proven end to end:/)).toContainText('no', { timeout: 30000 });
    await expect(page.getByText(/does not prove the path/)).toBeVisible();
    await expect(page.getByRole('img', { name: /Attack path graph/ })).toBeVisible();
    await page.getByRole('button', { name: 'Step 0 VALIDATED' }).click();
    const dlg = page.getByRole('dialog', { name: /Step 0: exploit nginx/ });
    await expect(dlg.getByText('tls-check@1.0.0')).toBeVisible();
    await expect(dlg.getByText('old nginx')).toBeVisible();
    await expect(page.getByText(/no monetary value/i)).toBeVisible();
    await expect(page.getByText(/Unknown inputs: exposure, business_service_dependency/)).toBeVisible();
  });

  test('replay studio only moves a cursor over recorded events', async ({ page }) => {
    await page.goto('/evidence-intel#replay');
    await page.getByLabel('Replay campaign').selectOption('c1');
    await page.getByRole('button', { name: 'Start replay session' }).click();
    await expect(page.getByText('Position 0 of 12 recorded events')).toBeVisible({ timeout: 30000 });
    await page.getByRole('button', { name: /Step forward/ }).click();
    await expect(page.getByText('Position 1 of 12 recorded events')).toBeVisible();
    await page.getByRole('button', { name: /Step back/ }).click();
    await expect(page.getByText('Position 0 of 12 recorded events')).toBeVisible();
    await page.getByRole('button', { name: /End/ }).click();
    await expect(page.getByText('Position 12 of 12 recorded events')).toBeVisible();
    await expect(page.getByText(/Deterministic/).first()).toBeVisible();
    await page.getByRole('button', { name: 'plan.approved' }).click();
    await expect(page.getByRole('dialog', { name: /Event 6: plan.approved/ })).toBeVisible();
    // every request replay made is a cursor/state/timeline read: nothing that could execute anything
    const mutating = calls.filter((c) => c.startsWith('POST') && /\/redteam\//.test(c)).map((c) => c.replace(/^POST /, ''));
    expect(mutating.every((p) => /\/redteam\/(campaigns\/c1\/replay|replays\/r1\/(move|compare))$/.test(p))).toBeTruthy();
    expect(calls.some((c) => /validation\/plans\/.*\/execute/.test(c))).toBeFalsy();
  });

  test('export center queues a job and offers download for finished ones', async ({ page }) => {
    await page.goto('/evidence-intel#exports');
    await expect(page.getByRole('button', { name: 'Download' })).toBeVisible({ timeout: 30000 });
    await expect(page.getByText(/second signature over every file/)).toBeVisible();
    await page.getByLabel('Export campaign').selectOption('c1');
    await page.getByRole('button', { name: 'Queue export' }).click();
    await expect.poll(() => calls.some((c) => c === 'POST /api/v1/evidence/exports')).toBeTruthy();
    await page.getByRole('button', { name: 'Details' }).first().click();
    await expect(page.getByText(/Self-verification: package signature valid ok/)).toBeVisible();
  });
});
