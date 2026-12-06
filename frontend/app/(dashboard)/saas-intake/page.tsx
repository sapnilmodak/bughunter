'use client';

import { FormEvent, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Cloud,
  GitBranch,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  Save,
  ShieldCheck,
  Trash2,
  Users,
  Zap,
} from 'lucide-react';
import { NeonButton } from '@/components/ui/NeonButton';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
import { ConsoleHeader, Panel, StatTile, StepRibbon, TabRail } from '@/components/console';
import { saasIntakeApi, type SaaSIntake, type SaaSIntakeCreate } from '@/lib/api/saas-intake';
import { saasThreatModelsApi } from '@/lib/api/saas-threat-models';
import type { DiscoveryApplyResult } from '@/lib/api/saas-intake-discovery';
import { attackSurface, scopeFlags } from '@/lib/saas-intake/insights';
import { DiscoveryPanel } from './DiscoveryPanel';
import { CheckField, MatrixField, TextAreaField, splitLines } from './FormFields';
import { IntakeOverview } from './IntakeOverview';
import { IntakeSsdlcPanel } from './IntakeSsdlcPanel';
import { ThreatModelWorkbench } from './ThreatModelWorkbench';
import { Banner, Chip, EmptyState, Field, RelTime, SkeletonRows, StatusDot, type Tone } from './ui';

const defaultForm: SaaSIntakeCreate = {
  name: 'Primary SaaS engagement',
  status: 'draft',
  domains: [],
  subdomains: [],
  api_endpoints: [],
  mobile_api_endpoints: [],
  cloud_assets: [],
  tech_stack: { languages: [], frameworks: [], cloud_providers: [], deployment_models: [], api_styles: [], database_engines: [], messaging: [], storage: [], ci_cd_tools: [] },
  environments: [{ name: 'production', base_url: '', data_sensitivity: 'customer-data', owner: '' }],
  tenants: [{ name: 'primary-test-tenant', tenant_id: '', plan: '', data_region: '' }],
  data_assets: [{ name: 'users', classification: 'confidential', location: 'application-db', owner: '' }],
  third_party_integrations: [],
  trust_boundaries: [],
  tenant_roles: [
    { name: 'admin', account_label: '', permissions: ['all'], auth_profile_id: null },
    { name: 'manager', account_label: '', permissions: [], auth_profile_id: null },
    { name: 'user', account_label: '', permissions: [], auth_profile_id: null },
  ],
  auth_methods: {
    password: true,
    oauth2: false,
    saml_sso: false,
    oidc: false,
    magic_link: false,
    mfa: false,
    providers: [],
    notes: '',
  },
  testing_boundaries: {
    in_scope: [],
    out_of_scope: [],
    allowed_test_types: ['authenticated_recon', 'authorization_matrix', 'safe_api_validation'],
    blocked_test_types: ['destructive_dos', 'data_deletion', 'payment_capture'],
    safe_words: [],
    contact: '',
  },
  rate_limits: {
    max_requests_per_second: 2,
    max_concurrency: 2,
    test_window: '',
    notes: '',
  },
  approval_gates: {
    written_authorization: false,
    production_testing_allowed: false,
    manual_poc_required: true,
    destructive_testing_allowed: false,
    approval_ticket: '',
    approvers: [],
  },
  evidence_requirements: {
    request_response: true,
    screenshots: true,
    role_matrix: true,
    audit_log_correlation: false,
    manual_reproduction_steps: true,
    required_fields: ['endpoint', 'role', 'tenant', 'impact', 'reproduction', 'remediation'],
  },
  notes: '',
};

function errorMessage(error: unknown) {
  if (!error) return '';
  if (error instanceof Error) return error.message;
  if (typeof error === 'object') {
    const e = error as { message?: unknown; detail?: unknown };
    if (typeof e.message === 'string' && e.message) return e.message;
    if (typeof e.detail === 'string' && e.detail) return e.detail;
    try {
      return JSON.stringify(error);
    } catch {
      return 'Request failed';
    }
  }
  return String(error);
}

const STATUS_TONE: Record<string, Tone> = {
  draft: 'neutral',
  ready: 'info',
  active: 'success',
  paused: 'warn',
  completed: 'accent',
};

const TAB_IDS = ['overview', 'scope', 'model', 'access', 'boundaries', 'discovery', 'threats'] as const;
type TabId = (typeof TAB_IDS)[number];
/** Tabs whose content is part of the editable intake form (shares the Save bar). */
const FORM_TABS: TabId[] = ['scope', 'model', 'access', 'boundaries'];

export default function SaaSIntakePage() {
  return (
    <TenantGate>
      <IntakeConsole />
    </TenantGate>
  );
}

function IntakeConsole() {
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedModelId, setSelectedModelId] = useState<string | null>(null);
  const [form, setForm] = useState<SaaSIntakeCreate>(defaultForm);
  const [lastAction, setLastAction] = useState('');
  const [activeTab, setActiveTab] = useState<TabId>('overview');

  const intakesQuery = useQuery({
    queryKey: ['saas-intake'],
    queryFn: () => saasIntakeApi.list({ limit: 20 }),
  });

  const selected = useMemo(
    () => intakesQuery.data?.find((item) => item.id === selectedId) || null,
    [intakesQuery.data, selectedId]
  );

  const threatModelsQuery = useQuery({
    queryKey: ['saas-threat-models', selectedId],
    queryFn: () => saasThreatModelsApi.list({ intake_id: selectedId || undefined, limit: 10 }),
    enabled: Boolean(selectedId),
  });

  const selectedModel = useMemo(
    () => threatModelsQuery.data?.find((model) => model.id === selectedModelId) || threatModelsQuery.data?.[0] || null,
    [selectedModelId, threatModelsQuery.data]
  );

  const saveMutation = useMutation({
    mutationFn: () => (selectedId ? saasIntakeApi.update(selectedId, form) : saasIntakeApi.create(form)),
    onSuccess: (intake) => {
      setSelectedId(intake.id);
      setForm(toForm(intake));
      setLastAction(`Saved ${intake.name}`);
      queryClient.invalidateQueries({ queryKey: ['saas-intake'] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => saasIntakeApi.delete(id),
    onSuccess: () => {
      setSelectedId(null);
      setForm(defaultForm);
      setLastAction('Deleted intake');
      queryClient.invalidateQueries({ queryKey: ['saas-intake'] });
    },
  });

  const generateThreatModelMutation = useMutation({
    mutationFn: (useEvidence: boolean) =>
      saasThreatModelsApi.generate({
        intake_id: selectedId as string,
        name: `${form.name} STRIDE PASTA model`,
        status: 'draft',
        use_evidence: useEvidence,
      }),
    onSuccess: (model) => {
      setSelectedModelId(model.id);
      setLastAction(`Generated threat model: ${model.name}`);
      queryClient.invalidateQueries({ queryKey: ['saas-threat-models', selectedId] });
    },
  });

  const deleteThreatModelMutation = useMutation({
    mutationFn: (id: string) => saasThreatModelsApi.delete(id),
    onSuccess: () => {
      setSelectedModelId(null);
      setLastAction('Deleted threat model');
      queryClient.invalidateQueries({ queryKey: ['saas-threat-models', selectedId] });
    },
  });

  const currentError =
    errorMessage(intakesQuery.error) ||
    errorMessage(threatModelsQuery.error) ||
    errorMessage(saveMutation.error) ||
    errorMessage(deleteMutation.error) ||
    errorMessage(generateThreatModelMutation.error) ||
    errorMessage(deleteThreatModelMutation.error);
  const readiness = selected?.readiness;

  function toForm(intake: SaaSIntake): SaaSIntakeCreate {
    return {
      name: intake.name,
      status: intake.status,
      domains: intake.domains || [],
      subdomains: intake.subdomains || [],
      api_endpoints: intake.api_endpoints || [],
      mobile_api_endpoints: intake.mobile_api_endpoints || [],
      cloud_assets: intake.cloud_assets || [],
      tech_stack: intake.tech_stack || defaultForm.tech_stack,
      environments: intake.environments || [],
      tenants: intake.tenants || [],
      data_assets: intake.data_assets || [],
      third_party_integrations: intake.third_party_integrations || [],
      trust_boundaries: intake.trust_boundaries || [],
      tenant_roles: intake.tenant_roles || [],
      auth_methods: intake.auth_methods || defaultForm.auth_methods,
      testing_boundaries: intake.testing_boundaries || defaultForm.testing_boundaries,
      rate_limits: intake.rate_limits || defaultForm.rate_limits,
      approval_gates: intake.approval_gates || defaultForm.approval_gates,
      evidence_requirements: intake.evidence_requirements || defaultForm.evidence_requirements,
      notes: intake.notes || '',
    };
  }

  function selectIntake(intake: SaaSIntake) {
    setSelectedId(intake.id);
    setSelectedModelId(null);
    setForm(toForm(intake));
  }

  // The open form must include what discovery applied, or the next save would remove it again.
  // Unsaved edits are kept: lists are unioned and auth flags are only ever switched on.
  function mergeApplied({ intake, apply_summary }: DiscoveryApplyResult) {
    setForm((prev) => {
      const next = { ...prev };
      for (const field of apply_summary.applied_fields) {
        if (field === 'auth_methods') {
          const enabled = Object.fromEntries(Object.entries(intake.auth_methods).filter(([, value]) => value === true));
          next.auth_methods = { ...prev.auth_methods, ...enabled, notes: intake.auth_methods.notes };
        } else {
          const key = field as 'domains' | 'subdomains' | 'api_endpoints' | 'mobile_api_endpoints' | 'cloud_assets';
          next[key] = Array.from(new Set([...(prev[key] || []), ...(intake[key] || [])]));
        }
      }
      return next;
    });
  }

  function updateRole(index: number, patch: Partial<SaaSIntakeCreate['tenant_roles'][number]>) {
    setForm((prev) => ({
      ...prev,
      tenant_roles: prev.tenant_roles.map((role, roleIndex) => (roleIndex === index ? { ...role, ...patch } : role)),
    }));
  }

  function addRole() {
    setForm((prev) => ({
      ...prev,
      tenant_roles: [...prev.tenant_roles, { name: '', account_label: '', permissions: [], auth_profile_id: null }],
    }));
  }

  function removeRole(index: number) {
    setForm((prev) => ({
      ...prev,
      tenant_roles: prev.tenant_roles.filter((_role, roleIndex) => roleIndex !== index),
    }));
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    saveMutation.mutate();
  }

  // Live summaries derived from the (possibly unsaved) form.
  const surface = attackSurface(form);
  const assetTotal = surface.reduce((sum, group) => sum + group.count, 0);
  const flags = scopeFlags(form);
  const criticalFlags = flags.filter((flag) => flag.level === 'critical').length;
  const percent = readiness?.completion_percent ?? 0;
  const models = threatModelsQuery.data || [];

  const railTabs = [
    { id: 'overview', label: 'Overview', badge: flags.length || undefined },
    { id: 'scope', label: 'Scope', badge: assetTotal },
    { id: 'model', label: 'Operating Model' },
    { id: 'access', label: 'Access', badge: form.tenant_roles.length },
    { id: 'boundaries', label: 'Boundaries' },
    { id: 'discovery', label: 'Discovery' },
    { id: 'threats', label: 'Threat Model', badge: models.length },
  ];

  const isFormTab = FORM_TABS.includes(activeTab);

  const formPanels = (
    <>
      {activeTab === 'scope' && (
        <>
          <Panel title="Engagement" icon={Cloud}>
            <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_200px]">
              <Field label="Name">
                <input
                  value={form.name}
                  onChange={(event) => setForm((prev) => ({ ...prev, name: event.target.value }))}
                  className="w-full"
                />
              </Field>
              <Field label="Status">
                <select
                  value={form.status}
                  onChange={(event) => setForm((prev) => ({ ...prev, status: event.target.value as SaaSIntakeCreate['status'] }))}
                  className="w-full"
                >
                  <option value="draft">draft</option>
                  <option value="ready">ready</option>
                  <option value="active">active</option>
                  <option value="paused">paused</option>
                  <option value="completed">completed</option>
                </select>
              </Field>
            </div>
          </Panel>

          <Panel title="Assets" icon={Cloud} subtitle="One entry per line. Everything here becomes part of the testable attack surface.">
            <div className="grid gap-4 lg:grid-cols-2">
              <TextAreaField label="SaaS domains" value={form.domains} onChange={(domains) => setForm((prev) => ({ ...prev, domains }))} />
              <TextAreaField label="Subdomains" value={form.subdomains} onChange={(subdomains) => setForm((prev) => ({ ...prev, subdomains }))} />
              <TextAreaField label="API endpoints" value={form.api_endpoints} onChange={(api_endpoints) => setForm((prev) => ({ ...prev, api_endpoints }))} />
              <TextAreaField
                label="Mobile/API endpoints"
                value={form.mobile_api_endpoints}
                onChange={(mobile_api_endpoints) => setForm((prev) => ({ ...prev, mobile_api_endpoints }))}
              />
              <div className="lg:col-span-2">
                <TextAreaField label="Cloud assets" value={form.cloud_assets} onChange={(cloud_assets) => setForm((prev) => ({ ...prev, cloud_assets }))} />
              </div>
            </div>
          </Panel>

          <Panel title="Tech Stack" icon={GitBranch} subtitle="Structured architecture signals drive dynamic MITRE selection, DFD depth, PASTA analysis, and risk scoring.">
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {([['languages', 'Languages'], ['frameworks', 'Frameworks'], ['cloud_providers', 'Cloud providers'], ['deployment_models', 'Deployment models'], ['api_styles', 'API styles'], ['database_engines', 'Database engines'], ['messaging', 'Message queues'], ['storage', 'Object storage'], ['ci_cd_tools', 'CI/CD tooling']] as const).map(([field, label]) => (
                <TextAreaField key={field} label={label} value={form.tech_stack[field]} rows={2} onChange={(value) => setForm((prev) => ({ ...prev, tech_stack: { ...prev.tech_stack, [field]: value } }))} />
              ))}
            </div>
          </Panel>
        </>
      )}

      {activeTab === 'model' && (
        <>
          <Panel>
            <MatrixField
              label="Environments"
              items={form.environments}
              fields={['name', 'base_url', 'data_sensitivity', 'owner']}
              onChange={(environments) => setForm((prev) => ({ ...prev, environments }))}
            />
          </Panel>
          <Panel>
            <MatrixField
              label="Tenants"
              items={form.tenants}
              fields={['name', 'tenant_id', 'plan', 'data_region']}
              onChange={(tenants) => setForm((prev) => ({ ...prev, tenants }))}
            />
          </Panel>
          <Panel>
            <MatrixField
              label="Data assets"
              items={form.data_assets}
              fields={['name', 'classification', 'location', 'owner']}
              onChange={(data_assets) => setForm((prev) => ({ ...prev, data_assets }))}
            />
          </Panel>
          <Panel>
            <MatrixField
              label="Third-party integrations"
              items={form.third_party_integrations}
              fields={['name', 'type', 'auth_type', 'callback_urls']}
              onChange={(third_party_integrations) => setForm((prev) => ({ ...prev, third_party_integrations }))}
            />
          </Panel>
          <Panel>
            <MatrixField
              label="Trust boundaries"
              items={form.trust_boundaries}
              fields={['name', 'source', 'destination', 'controls']}
              onChange={(trust_boundaries) => setForm((prev) => ({ ...prev, trust_boundaries }))}
            />
          </Panel>
        </>
      )}

      {activeTab === 'access' && (
        <>
          <Panel
            title="Tenant Roles"
            icon={Users}
            subtitle="Authorization testing needs two or more roles with test accounts."
            aside={
              <NeonButton variant="ghost" size="sm" onClick={addRole}>
                <Plus className="mr-2 h-4 w-4" />
                Add
              </NeonButton>
            }
          >
            {form.tenant_roles.length === 0 ? (
              <EmptyState icon={Users} title="No roles declared" hint="Add at least two roles to validate the role and tenant matrix." />
            ) : (
              <div className="space-y-2">
                <div className="hidden gap-3 px-3 text-[11px] font-medium uppercase tracking-wide text-text-muted lg:grid lg:grid-cols-[160px_1fr_1fr_36px]">
                  <span>Role</span>
                  <span>Account label</span>
                  <span>Permissions</span>
                  <span />
                </div>
                {form.tenant_roles.map((role, index) => (
                  <div key={`${role.name}-${index}`} className="grid gap-2 rounded-lg border border-veil/10 bg-veil/[0.03] p-2.5 sm:grid-cols-2 lg:grid-cols-[160px_1fr_1fr_36px]">
                    <input
                      placeholder="role"
                      aria-label="Role name"
                      value={role.name}
                      onChange={(event) => updateRole(index, { name: event.target.value })}
                    />
                    <input
                      placeholder="account label"
                      aria-label="Account label"
                      value={role.account_label || ''}
                      onChange={(event) => updateRole(index, { account_label: event.target.value })}
                    />
                    <input
                      placeholder="permissions"
                      aria-label="Permissions"
                      value={(role.permissions || []).join(', ')}
                      onChange={(event) => updateRole(index, { permissions: splitLines(event.target.value) })}
                    />
                    <button
                      type="button"
                      onClick={() => removeRole(index)}
                      className="flex h-9 w-9 items-center justify-center rounded-lg border border-error/30 text-error hover:bg-error/10"
                      aria-label="Remove role"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <Panel title="Auth Methods" icon={KeyRound}>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {(['password', 'oauth2', 'saml_sso', 'oidc', 'magic_link', 'mfa'] as const).map((method) => (
                <CheckField
                  key={method}
                  label={method}
                  checked={Boolean(form.auth_methods[method])}
                  onChange={(checked) =>
                    setForm((prev) => ({
                      ...prev,
                      auth_methods: { ...prev.auth_methods, [method]: checked },
                    }))
                  }
                />
              ))}
            </div>
            <div className="mt-4 grid gap-4 lg:grid-cols-2">
              <TextAreaField
                label="Providers"
                value={form.auth_methods.providers}
                onChange={(providers) => setForm((prev) => ({ ...prev, auth_methods: { ...prev.auth_methods, providers } }))}
                rows={3}
              />
              <Field label="Auth notes">
                <textarea
                  rows={3}
                  value={form.auth_methods.notes || ''}
                  onChange={(event) => setForm((prev) => ({ ...prev, auth_methods: { ...prev.auth_methods, notes: event.target.value } }))}
                  className="w-full"
                />
              </Field>
            </div>
          </Panel>
        </>
      )}

      {activeTab === 'boundaries' && (
        <>
          <Panel title="Boundaries" icon={ShieldCheck}>
            <div className="grid gap-4 lg:grid-cols-2">
              <TextAreaField
                label="In scope"
                value={form.testing_boundaries.in_scope}
                onChange={(in_scope) => setForm((prev) => ({ ...prev, testing_boundaries: { ...prev.testing_boundaries, in_scope } }))}
              />
              <TextAreaField
                label="Out of scope"
                value={form.testing_boundaries.out_of_scope}
                onChange={(out_of_scope) => setForm((prev) => ({ ...prev, testing_boundaries: { ...prev.testing_boundaries, out_of_scope } }))}
              />
              <TextAreaField
                label="Allowed test types"
                value={form.testing_boundaries.allowed_test_types}
                onChange={(allowed_test_types) =>
                  setForm((prev) => ({ ...prev, testing_boundaries: { ...prev.testing_boundaries, allowed_test_types } }))
                }
              />
              <TextAreaField
                label="Blocked test types"
                value={form.testing_boundaries.blocked_test_types}
                onChange={(blocked_test_types) =>
                  setForm((prev) => ({ ...prev, testing_boundaries: { ...prev.testing_boundaries, blocked_test_types } }))
                }
              />
            </div>
            <div className="mt-4 grid gap-4 lg:grid-cols-[minmax(0,1fr)_280px]">
              <TextAreaField
                label="Safe words"
                value={form.testing_boundaries.safe_words}
                onChange={(safe_words) => setForm((prev) => ({ ...prev, testing_boundaries: { ...prev.testing_boundaries, safe_words } }))}
                rows={3}
              />
              <Field label="Emergency contact">
                <input
                  value={form.testing_boundaries.contact || ''}
                  onChange={(event) => setForm((prev) => ({ ...prev, testing_boundaries: { ...prev.testing_boundaries, contact: event.target.value } }))}
                  className="w-full"
                />
              </Field>
            </div>
          </Panel>

          <Panel title="Approval & Evidence" icon={ShieldCheck}>
            <h3 className="mb-2 text-[11px] font-medium uppercase tracking-wide text-text-muted">Approval gates</h3>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              {([
                ['written_authorization', 'Written authorization'],
                ['production_testing_allowed', 'Production allowed'],
                ['manual_poc_required', 'Manual POC required'],
                ['destructive_testing_allowed', 'Destructive allowed'],
              ] as const).map(([key, label]) => (
                <CheckField
                  key={key}
                  label={label}
                  checked={Boolean(form.approval_gates[key])}
                  onChange={(checked) =>
                    setForm((prev) => ({
                      ...prev,
                      approval_gates: { ...prev.approval_gates, [key]: checked },
                    }))
                  }
                />
              ))}
            </div>
            <div className="mt-4 grid gap-4 lg:grid-cols-[280px_minmax(0,1fr)]">
              <Field label="Approval ticket">
                <input
                  value={form.approval_gates.approval_ticket || ''}
                  onChange={(event) => setForm((prev) => ({ ...prev, approval_gates: { ...prev.approval_gates, approval_ticket: event.target.value } }))}
                  className="w-full"
                />
              </Field>
              <TextAreaField
                label="Approvers"
                value={form.approval_gates.approvers}
                onChange={(approvers) => setForm((prev) => ({ ...prev, approval_gates: { ...prev.approval_gates, approvers } }))}
                rows={2}
              />
            </div>
            <h3 className="mb-2 mt-5 text-[11px] font-medium uppercase tracking-wide text-text-muted">Evidence requirements</h3>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
              {([
                ['request_response', 'Request/response'],
                ['screenshots', 'Screenshots'],
                ['role_matrix', 'Role matrix'],
                ['audit_log_correlation', 'Audit log'],
                ['manual_reproduction_steps', 'Manual steps'],
              ] as const).map(([key, label]) => (
                <CheckField
                  key={key}
                  label={label}
                  checked={Boolean(form.evidence_requirements[key])}
                  onChange={(checked) =>
                    setForm((prev) => ({
                      ...prev,
                      evidence_requirements: { ...prev.evidence_requirements, [key]: checked },
                    }))
                  }
                />
              ))}
            </div>
            <div className="mt-4">
              <TextAreaField
                label="Required report fields"
                value={form.evidence_requirements.required_fields}
                onChange={(required_fields) =>
                  setForm((prev) => ({ ...prev, evidence_requirements: { ...prev.evidence_requirements, required_fields } }))
                }
                rows={3}
              />
            </div>
          </Panel>

          <Panel title="Rate Limits & Notes" icon={Zap}>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <Field label="Requests/sec">
                <input
                  type="number"
                  min={0}
                  step={0.1}
                  value={form.rate_limits.max_requests_per_second}
                  onChange={(event) =>
                    setForm((prev) => ({ ...prev, rate_limits: { ...prev.rate_limits, max_requests_per_second: Number(event.target.value) } }))
                  }
                  className="w-full"
                />
              </Field>
              <Field label="Concurrency">
                <input
                  type="number"
                  min={1}
                  value={form.rate_limits.max_concurrency}
                  onChange={(event) =>
                    setForm((prev) => ({ ...prev, rate_limits: { ...prev.rate_limits, max_concurrency: Number(event.target.value) } }))
                  }
                  className="w-full"
                />
              </Field>
              <div className="sm:col-span-2">
                <Field label="Test window">
                  <input
                    value={form.rate_limits.test_window || ''}
                    onChange={(event) => setForm((prev) => ({ ...prev, rate_limits: { ...prev.rate_limits, test_window: event.target.value } }))}
                    className="w-full"
                  />
                </Field>
              </div>
            </div>
            <div className="mt-4">
              <Field label="Notes">
                <textarea
                  rows={4}
                  value={form.notes || ''}
                  onChange={(event) => setForm((prev) => ({ ...prev, notes: event.target.value }))}
                  className="w-full"
                />
              </Field>
            </div>
          </Panel>
        </>
      )}
    </>
  );

  return (
    <div className="console-stack">
      <style>{`.cc-rail-tab-on:hover{color:var(--bg)} .console-panel-head{flex-wrap:wrap;row-gap:10px} .console-panel-title-wrap{flex:1 1 240px;min-width:0} .console-panel-aside{flex-wrap:wrap} .console-stack input:not([type='checkbox']):not([type='radio']):not([type='file']), .console-stack select, .console-stack textarea{padding:8px 12px}`}</style>
      <ConsoleHeader
        crumbs={['Engagements', 'SaaS Intake']}
        title="SaaS Intake"
        icon={Cloud}
        subtitle="Scope, assets, roles, auth, boundaries, and rate limits."
        actions={
          <>
            <NeonButton
              variant="ghost"
              onClick={() => {
                setSelectedId(null);
                setForm(defaultForm);
              }}
            >
              <Plus className="mr-2 h-4 w-4" />
              New
            </NeonButton>
            <NeonButton variant="ghost" onClick={() => intakesQuery.refetch()} isLoading={intakesQuery.isFetching}>
              <RefreshCw className="mr-2 h-4 w-4" />
              Refresh
            </NeonButton>
          </>
        }
      />
      <StepRibbon title="SaaS intake" steps={[{"label":"Describe the product","hint":"Domains, APIs, tenants, data and integrations"},{"label":"Draw the boundaries","hint":"Trust boundaries and testing limits"},{"label":"Threat-model","hint":"Generate the STRIDE and ATT&CK model from the intake"}]} />

      {currentError ? <Banner tone="error">{currentError}</Banner> : null}
      {lastAction ? (
        <Banner tone="success" onDismiss={() => setLastAction('')}>
          {lastAction}
        </Banner>
      ) : null}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[300px_minmax(0,1fr)] xl:items-start">
        <div className="min-w-0 xl:sticky xl:top-4">
          <Panel
            title="Engagements"
            aside={<Chip>{intakesQuery.data?.length ?? 0}</Chip>}
            bodyClassName="!p-2"
          >
            {intakesQuery.isLoading ? (
              <SkeletonRows rows={4} />
            ) : !intakesQuery.data?.length ? (
              <EmptyState icon={Cloud} title="No intake profiles yet." hint="Fill in the form and save to create your first engagement." />
            ) : (
              <ul className="max-h-[420px] space-y-1 overflow-y-auto xl:max-h-[calc(100vh-260px)]">
                {intakesQuery.data.map((intake) => {
                  const ready = intake.readiness?.ready_for_authenticated_recon;
                  const active = selectedId === intake.id;
                  return (
                    <li key={intake.id}>
                      <button
                        type="button"
                        onClick={() => selectIntake(intake)}
                        aria-pressed={active}
                        className={`flex w-full items-center gap-3 rounded-lg border px-3 py-2.5 text-left transition ${
                          active ? 'border-accent/60 bg-accent/[0.06]' : 'border-transparent hover:bg-veil/5'
                        }`}
                      >
                        <StatusDot tone={STATUS_TONE[intake.status] || 'neutral'} />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium text-text-primary" title={intake.name}>
                            {intake.name}
                          </span>
                          <span className="block text-xs text-text-muted">
                            {intake.status} · <RelTime value={intake.updated_at} />
                          </span>
                        </span>
                        <Chip tone={ready ? 'success' : 'warn'}>{intake.readiness?.completion_percent || 0}%</Chip>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </Panel>
        </div>

        <div className="min-w-0 space-y-5">
          <div className="console-kpi-grid">
            <StatTile
              label="Readiness"
              value={`${percent}%`}
              icon={ShieldCheck}
              tone={readiness?.ready_for_authenticated_recon ? 'green' : 'amber'}
              hint={selected ? (readiness?.ready_for_authenticated_recon ? 'Ready for authenticated recon' : `${readiness?.missing_sections?.length ?? 0} section(s) missing`) : 'Unsaved intake'}
            />
            <StatTile label="Assets in scope" value={assetTotal} icon={Cloud} tone="accent" hint={`${surface.filter((g) => g.count).length} of ${surface.length} groups declared`} />
            <StatTile label="Roles" value={form.tenant_roles.filter((r) => r.name.trim()).length} icon={Users} tone="blue" hint={`${form.tenants.length} tenant(s)`} />
            <StatTile
              label="Scope flags"
              value={flags.length}
              icon={KeyRound}
              tone={criticalFlags ? 'red' : flags.length ? 'amber' : 'green'}
              hint={criticalFlags ? `${criticalFlags} critical` : flags.length ? 'Review before testing' : 'No concerns'}
            />
          </div>

          <TabRail tabs={railTabs} active={activeTab} onChange={(id) => setActiveTab(id as TabId)} ariaLabel="SaaS intake sections" />

          {activeTab === 'overview' && (
            <>
              <IntakeOverview form={form} saved={selected} />
              <div className="grid gap-5 lg:grid-cols-2">
                <Panel title="Readiness" icon={ShieldCheck}>
                  <div className="flex items-end gap-3">
                    <div className="text-4xl font-heading text-accent">{readiness?.completion_percent ?? 0}%</div>
                    <p className="pb-1 text-xs text-text-muted">of required intake sections complete</p>
                  </div>
                  <div className="mt-4 flex flex-wrap gap-1.5">
                    {(readiness?.missing_sections || ['unsaved']).map((section) => (
                      <Chip key={section} tone="warn">{section}</Chip>
                    ))}
                  </div>
                  <ol className="mt-5 space-y-2">
                    {(selected?.next_workflow || []).map((phase) => (
                      <li key={phase.phase} className="flex items-center justify-between gap-3 rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2">
                        <p className="truncate text-sm font-medium text-text-primary" title={phase.phase}>{phase.phase}</p>
                        <Chip tone={phase.status === 'ready' || phase.status === 'complete' ? 'success' : 'neutral'}>{phase.status}</Chip>
                      </li>
                    ))}
                  </ol>
                </Panel>
                <IntakeSsdlcPanel intake={selected} />
              </div>
            </>
          )}

          {isFormTab && (
            <form onSubmit={handleSubmit} className="space-y-5">
              {formPanels}
              <div className="sticky bottom-3 z-10 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-veil/15 bg-[var(--card)] px-4 py-3 shadow-lg">
                <p className="min-w-0 truncate text-xs text-text-muted" title={form.name}>
                  Editing <span className="font-medium text-text-primary">{form.name || 'Untitled intake'}</span>
                  {selectedId ? '' : ' (not saved yet)'}
                </p>
                <div className="flex flex-wrap justify-end gap-3">
                  {selectedId ? (
                    <NeonButton variant="danger" onClick={() => deleteMutation.mutate(selectedId)} isLoading={deleteMutation.isPending}>
                      <Trash2 className="mr-2 h-4 w-4" />
                      Delete
                    </NeonButton>
                  ) : null}
                  <NeonButton type="submit" isLoading={saveMutation.isPending}>
                    {saveMutation.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Save className="mr-2 h-4 w-4" />}
                    Save intake
                  </NeonButton>
                </div>
              </div>
            </form>
          )}

          {activeTab === 'discovery' && <DiscoveryPanel key={selectedId ?? 'new'} intakeId={selectedId} onApplied={mergeApplied} />}

          {activeTab === 'threats' && (
            <ThreatModelWorkbench
              selectedId={selectedId}
              model={selectedModel}
              models={models}
              isLoading={threatModelsQuery.isLoading || threatModelsQuery.isFetching}
              isGenerating={generateThreatModelMutation.isPending}
              isDeleting={deleteThreatModelMutation.isPending}
              onGenerate={(useEvidence) => generateThreatModelMutation.mutate(useEvidence)}
              onSelect={setSelectedModelId}
              onDelete={(id) => deleteThreatModelMutation.mutate(id)}
            />
          )}
        </div>
      </div>
    </div>
  );
}
