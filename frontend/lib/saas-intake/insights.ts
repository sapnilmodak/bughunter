import type { SaaSIntakeCreate } from '@/lib/api/saas-intake';

export type FlagLevel = 'critical' | 'warning' | 'info';
export type ScopeFlag = { id: string; level: FlagLevel; title: string; detail: string };

const clean = (values: Array<string | undefined | null> | undefined) =>
  (values ?? []).map((v) => String(v ?? '').trim()).filter(Boolean);
const norm = (v: string) => v.trim().toLowerCase();
const SENSITIVE = /confidential|restricted|secret|pii|phi|pci|regulated|customer/i;

/**
 * Deterministic scope and safety review of an intake as currently edited.
 * Everything here is derived from the form; nothing is guessed. A flag means "a
 * human should look at this before testing starts", not that the intake is invalid.
 */
export function scopeFlags(form: SaaSIntakeCreate): ScopeFlag[] {
  const flags: ScopeFlag[] = [];
  const gates = form.approval_gates;
  const bounds = form.testing_boundaries;
  const add = (id: string, level: FlagLevel, title: string, detail: string) => flags.push({ id, level, title, detail });

  if (gates.production_testing_allowed && !gates.written_authorization) {
    add('prod-no-auth', 'critical', 'Production testing without written authorization', 'Production is marked testable but no written authorization is recorded. Obtain it before any live test.');
  }
  if (gates.destructive_testing_allowed) {
    add('destructive', gates.written_authorization ? 'warning' : 'critical', 'Destructive testing is allowed',
      gates.written_authorization ? 'Confirm data-deletion and DoS-style tests are intended and have rollback plans.' : 'Destructive testing is enabled with no written authorization recorded.');
  }

  const inScope = new Set(clean(bounds.in_scope).map(norm));
  const overlap = clean(bounds.out_of_scope).filter((t) => inScope.has(norm(t)));
  if (overlap.length) {
    add('scope-conflict', 'critical', 'Targets are both in scope and out of scope', `Resolve before testing: ${overlap.slice(0, 3).join(', ')}${overlap.length > 3 ? '…' : ''}`);
  }
  const blocked = new Set(clean(bounds.blocked_test_types).map(norm));
  const contradictory = clean(bounds.allowed_test_types).filter((t) => blocked.has(norm(t)));
  if (contradictory.length) {
    add('test-type-conflict', 'critical', 'Test types are both allowed and blocked', `Conflicting: ${contradictory.join(', ')}`);
  }

  if (!inScope.size && !clean(form.domains).length && !clean(form.api_endpoints).length) {
    add('no-targets', 'warning', 'No testable targets declared', 'Add in-scope targets, domains or API endpoints so authorized testing has something to run against.');
  }
  if (form.rate_limits.max_requests_per_second > 10) {
    add('high-rate', 'warning', 'High request rate', `${form.rate_limits.max_requests_per_second} req/s may disrupt a live service. Confirm the tenant can absorb it.`);
  }
  if (gates.written_authorization && !(gates.approval_ticket ?? '').trim()) {
    add('no-ticket', 'warning', 'Authorization has no ticket reference', 'Record the approval ticket so the authorization is auditable.');
  }
  if (gates.written_authorization && !clean(gates.approvers).length) {
    add('no-approvers', 'warning', 'No named approvers', 'List who approved the engagement.');
  }
  if (!(bounds.contact ?? '').trim()) {
    add('no-contact', 'warning', 'No emergency contact', 'Provide a contact to reach if testing causes impact.');
  }
  const accounts = form.tenant_roles.filter((r) => r.name.trim() && (r.account_label ?? '').trim()).length;
  if (accounts < 2) {
    add('few-roles', 'info', 'Authorization testing needs two or more roles', 'Add at least two roles with test accounts to validate the role and tenant matrix.');
  }
  if (clean(form.api_endpoints).length && !clean(form.tech_stack.api_styles).length) {
    add('api-style', 'info', 'API style not declared', 'Declaring REST, GraphQL or gRPC improves threat-model and test selection.');
  }
  const noUrl = form.environments.filter((e) => e.name.trim() && !(e.base_url ?? '').trim());
  if (noUrl.length) {
    add('env-url', 'info', 'Environment without a base URL', `Missing for: ${noUrl.map((e) => e.name).join(', ')}`);
  }
  const order: Record<FlagLevel, number> = { critical: 0, warning: 1, info: 2 };
  return flags.sort((a, b) => order[a.level] - order[b.level]);
}

export type SurfaceGroup = { id: string; label: string; count: number; samples: string[]; sensitive?: boolean };

/** Asset groups for the attack-surface map (blank rows are ignored). */
export function attackSurface(form: SaaSIntakeCreate): SurfaceGroup[] {
  const pick = (id: string, label: string, items: string[], sensitive = false): SurfaceGroup => ({ id, label, count: items.length, samples: items.slice(0, 3), sensitive });
  return [
    pick('domains', 'Domains', [...clean(form.domains), ...clean(form.subdomains)]),
    pick('apis', 'API endpoints', [...clean(form.api_endpoints), ...clean(form.mobile_api_endpoints)]),
    pick('cloud', 'Cloud assets', clean(form.cloud_assets)),
    pick('envs', 'Environments', clean(form.environments.map((e) => e.name))),
    pick('tenants', 'Tenants', clean(form.tenants.map((t) => t.name))),
    pick('roles', 'Roles', clean(form.tenant_roles.map((r) => r.name))),
    pick('data', 'Data assets', clean(form.data_assets.map((d) => d.name)), form.data_assets.some((d) => SENSITIVE.test(d.classification ?? ''))),
    pick('third', 'Third parties', clean(form.third_party_integrations.map((t) => t.name))),
  ];
}
