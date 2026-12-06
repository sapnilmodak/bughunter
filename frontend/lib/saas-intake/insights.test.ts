import { describe, expect, it } from 'vitest';
import type { SaaSIntakeCreate } from '@/lib/api/saas-intake';
import { attackSurface, scopeFlags } from './insights';

function baseForm(overrides: Partial<SaaSIntakeCreate> = {}): SaaSIntakeCreate {
  return {
    name: 'Acme',
    status: 'draft',
    domains: ['acme.com'],
    subdomains: [],
    api_endpoints: [],
    mobile_api_endpoints: [],
    cloud_assets: [],
    tech_stack: { languages: [], frameworks: [], cloud_providers: [], deployment_models: [], api_styles: [], database_engines: [], messaging: [], storage: [], ci_cd_tools: [] },
    environments: [{ name: 'production', base_url: 'https://acme.com' }],
    tenants: [{ name: 't1' }],
    data_assets: [],
    third_party_integrations: [],
    trust_boundaries: [],
    tenant_roles: [
      { name: 'admin', account_label: 'a@x', permissions: [] },
      { name: 'user', account_label: 'u@x', permissions: [] },
    ],
    auth_methods: { password: true, oauth2: false, saml_sso: false, oidc: false, magic_link: false, mfa: true, providers: [] },
    testing_boundaries: { in_scope: ['acme.com'], out_of_scope: [], allowed_test_types: ['safe_api_validation'], blocked_test_types: ['destructive_dos'], safe_words: [], contact: 'sec@acme.com' },
    rate_limits: { max_requests_per_second: 2, max_concurrency: 2 },
    approval_gates: { written_authorization: true, production_testing_allowed: false, manual_poc_required: true, destructive_testing_allowed: false, approval_ticket: 'SEC-1', approvers: ['ciso'] },
    evidence_requirements: { request_response: true, screenshots: true, role_matrix: true, audit_log_correlation: false, manual_reproduction_steps: true, required_fields: [] },
    notes: '',
    ...overrides,
  };
}

const ids = (form: SaaSIntakeCreate) => scopeFlags(form).map((f) => f.id);

describe('scopeFlags', () => {
  it('is quiet for a complete, consistent intake', () => {
    expect(scopeFlags(baseForm())).toEqual([]);
  });

  it('flags production testing without written authorization as critical', () => {
    const f = baseForm({ approval_gates: { ...baseForm().approval_gates, production_testing_allowed: true, written_authorization: false } });
    expect(scopeFlags(f)[0]).toMatchObject({ id: 'prod-no-auth', level: 'critical' });
  });

  it('escalates destructive testing only when it is unauthorized', () => {
    const gates = { ...baseForm().approval_gates, destructive_testing_allowed: true };
    expect(scopeFlags(baseForm({ approval_gates: gates })).find((x) => x.id === 'destructive')?.level).toBe('warning');
    expect(scopeFlags(baseForm({ approval_gates: { ...gates, written_authorization: false } })).find((x) => x.id === 'destructive')?.level).toBe('critical');
  });

  it('detects in/out of scope and allowed/blocked conflicts case-insensitively', () => {
    const f = baseForm({ testing_boundaries: { ...baseForm().testing_boundaries, out_of_scope: ['ACME.com '], allowed_test_types: ['Destructive_DoS'] } });
    expect(ids(f)).toEqual(expect.arrayContaining(['scope-conflict', 'test-type-conflict']));
  });

  it('warns on high rate, missing ticket, approvers and contact', () => {
    const f = baseForm({
      rate_limits: { max_requests_per_second: 25, max_concurrency: 1 },
      approval_gates: { ...baseForm().approval_gates, approval_ticket: ' ', approvers: [] },
      testing_boundaries: { ...baseForm().testing_boundaries, contact: '' },
    });
    expect(ids(f)).toEqual(expect.arrayContaining(['high-rate', 'no-ticket', 'no-approvers', 'no-contact']));
  });

  it('does not ask for a ticket when no authorization is claimed', () => {
    const f = baseForm({ approval_gates: { ...baseForm().approval_gates, written_authorization: false, approval_ticket: '', approvers: [] } });
    expect(ids(f)).not.toContain('no-ticket');
    expect(ids(f)).not.toContain('no-approvers');
  });

  it('needs two roles with accounts for authorization testing', () => {
    expect(ids(baseForm({ tenant_roles: [{ name: 'admin', account_label: 'a', permissions: [] }, { name: 'user', account_label: '', permissions: [] }] }))).toContain('few-roles');
  });

  it('flags an intake with no targets at all', () => {
    const f = baseForm({ domains: [], testing_boundaries: { ...baseForm().testing_boundaries, in_scope: [] } });
    expect(ids(f)).toContain('no-targets');
  });

  it('orders critical before warning before info', () => {
    const f = baseForm({ api_endpoints: ['/v1'], rate_limits: { max_requests_per_second: 99, max_concurrency: 1 }, approval_gates: { ...baseForm().approval_gates, production_testing_allowed: true, written_authorization: false } });
    const levels = scopeFlags(f).map((x) => x.level);
    expect(levels).toEqual([...levels].sort((a, b) => ['critical', 'warning', 'info'].indexOf(a) - ['critical', 'warning', 'info'].indexOf(b)));
    expect(levels[0]).toBe('critical');
  });
});

describe('attackSurface', () => {
  it('counts non-blank assets per group and keeps three samples', () => {
    const f = baseForm({ domains: ['a.com', ' ', 'b.com'], subdomains: ['x.a.com', 'y.a.com'], api_endpoints: ['/v1'], mobile_api_endpoints: ['/m1'] });
    const groups = Object.fromEntries(attackSurface(f).map((g) => [g.id, g]));
    expect(groups.domains.count).toBe(4);
    expect(groups.domains.samples).toHaveLength(3);
    expect(groups.apis.count).toBe(2);
  });

  it('marks data assets sensitive from their classification', () => {
    const f = baseForm({ data_assets: [{ name: 'users', classification: 'Confidential' }] });
    expect(attackSurface(f).find((g) => g.id === 'data')?.sensitive).toBe(true);
    expect(attackSurface(baseForm({ data_assets: [{ name: 'logs', classification: 'public' }] })).find((g) => g.id === 'data')?.sensitive).toBe(false);
  });
});
