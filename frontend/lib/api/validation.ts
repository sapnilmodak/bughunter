import { apiClient } from './client';

type Q = Record<string, string | number | boolean | undefined>;
const B = '/redteam/validation';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }
export const VALIDATION_PERMISSIONS = { read: 'validation:read', manage: 'validation:manage', review: 'validation:review' } as const;

export type Outcome = 'SATISFIED' | 'UNSATISFIED' | 'UNKNOWN' | 'CONDITIONAL' | 'NOT_EVALUATED';
export interface PreItem { type?: string; kind?: string; outcome: Outcome; explanation: string; required_known?: boolean; source?: string }
export interface PreAnalysis { overall: Outcome; can_proceed: boolean; items: PreItem[]; note: string }

export interface ModuleRow {
  module_id: string; name: string; category: string; risk: string; publisher: string; description?: string | null; version: string; status: string; version_count: number; status_counts: Record<string, number>;
  signature_status: string; integrity_status: string; supported_asset_types: string[]; supported_platforms: string[]; capabilities: string[]; environments: string[]; adapter_id: string;
}
export interface VersionRow {
  module_id: string; version: string; status: string; risk: string; category: string; adapter_id: string; publisher_id: string; artifact_sha256: string; manifest_sha256: string; signature_status: string; integrity_status: string;
  registered_by: string; registered_at: number; name?: string; description?: string; capabilities?: string[]; supported_asset_types?: string[]; supported_platforms?: string[]; environments?: string[];
  manifest?: Record<string, any>; methodology?: string; input_schema?: Record<string, any>; preconditions?: Record<string, any>[]; expected_observations?: { name: string }[]; execution?: Record<string, any>;
  evidence_requirements?: Record<string, any>; history?: { action: string; actor: string; from_status: string; to_status: string; comment: string | null; created_at: number }[];
}
export interface ModuleDetail { module_id: string; name: string; description: string | null; category: string; publisher: { name: string; status: string; key_fingerprint: string } | null; versions: VersionRow[]; detail: VersionRow | null; revoked_at: number | null; revoke_reason: string | null }
export interface VersionCheck { ok: boolean; problems: string[]; checks?: Record<string, boolean>; [k: string]: any }
export interface Publisher { publisher_id: string; name: string; key_fingerprint: string; status: string; added_by: string; added_at: number;revoked_at?: number | null; revoke_reason?: string | null }

export interface Compat {
  module_id: string; version: string; name: string; category: string; risk: string; compatible: boolean; reasons: string[]; preconditions: PreAnalysis; input_template: Record<string, any>; expected_observations: { name: string }[];
}
export interface PlanItem { item_id: string; seq: number; asset_id: string; module_id: string; module_version: string; finding_id: string | null; status: string; risk: string; input: Record<string, any>; preconditions?: Record<string, any> }
export interface Plan {
  plan_id: string; campaign_id: string; name: string; status: string; plan_version: number; risk: string; environment: string; created_by: string; created_at: number; submitted_by?: string | null; decided_by?: string | null;
  decision_comment?: string | null; validation?: { ok: boolean; items: any[]; campaign_problems: string[] } | null; items?: PlanItem[];
}
export interface PlanCheck { plan_id: string; ok: boolean; campaign_problems: string[]; items: { item_id: string; seq: number; module_id: string; ok: boolean; problems: string[]; preconditions?: PreAnalysis }[] }
export interface Observation { kind: string; name: string; value: any; expected?: any }
export interface Result {
  result_id: string; plan_id: string; campaign_id: string; module_id: string; module_version: string; asset_id: string; finding_id: string | null; status: string; verification_level: string; confidence: string;
  summary: string; error?: string | null; cleanup_status: string; executed_by: string; started_at: number; ended_at: number; correlation_id: string; evidence_artifact_id: string | null;
  observations?: Observation[]; preconditions?: PreAnalysis; environment?: string; [k: string]: any;
}
export interface AuditEvent { seq: number; event_type: string; actor: string; resource_kind: string | null; resource_id: string | null; result: string; occurred_at: number; correlation_id?: string; entry_hash?: string; payload?: Record<string, any> }
export interface Overview {
  modules: { registered: number; versions: number; by_status: Record<string, number>; approved_or_active: number; revoked: number; pending_review: number };
  plans: { total: number; by_status: Record<string, number> };
  results: { total: number; by_status: Record<string, number>; completed: number; inconclusive: number; blocked_by_policy: number };
  publishers: number; adapters: { adapter_id: string; version: string; categories: string[]; network: boolean; description: string }[]; recent_events: AuditEvent[]; sources: string;
}
export interface PathValidation { analysis_id: string; path_id: string; steps: { step: number; label: string; validation: string; result_id: string | null; attempts: number }[]; coverage: Record<string, number>; chain_proven: boolean; note: string }

export const validationApi = {
  overview: (ws: string) => apiClient.get<Overview>(`${B}/overview`, w(ws)),
  publishers: (ws: string) => apiClient.get<{ items: Publisher[] }>(`${B}/publishers`, w(ws)),
  addPublisher: (ws: string, body: { name: string; public_key_pem: string }) => apiClient.post<Publisher>(`${B}/publishers`, body, w(ws)),
  revokePublisher: (ws: string, id: string, reason: string) => apiClient.post<Publisher>(`${B}/publishers/${id}/revoke`, { reason }, w(ws)),

  modules: (ws: string, p?: Q) => apiClient.get<Page<ModuleRow>>(`${B}/modules`, w(ws, p)),
  module: (ws: string, id: string) => apiClient.get<ModuleDetail>(`${B}/modules/${id}`, w(ws)),
  versions: (ws: string, id: string) => apiClient.get<{ module_id: string; items: VersionRow[] }>(`${B}/modules/${id}/versions`, w(ws)),
  version: (ws: string, id: string, v: string) => apiClient.get<VersionRow>(`${B}/modules/${id}/versions/${v}`, w(ws)),
  registerModule: (ws: string, body: { manifest: Record<string, any>; signature: string; artifact: string }) => apiClient.post<VersionRow>(`${B}/modules`, body, w(ws)),
  verifyVersion: (ws: string, id: string, v: string) => apiClient.post<VersionCheck>(`${B}/modules/${id}/versions/${v}/verify`, {}, w(ws)),
  review: (ws: string, id: string, version: string, verdict: 'approve' | 'reject', comment: string) => apiClient.post<VersionRow>(`${B}/modules/${id}/review`, { version, verdict, comment }, w(ws)),
  approve: (ws: string, id: string, version: string, comment: string) => apiClient.post<VersionRow>(`${B}/modules/${id}/approve`, { version, comment }, w(ws)),
  lifecycle: (ws: string, id: string, version: string, action: 'activate' | 'deactivate' | 'deprecate', reason: string) => apiClient.post<VersionRow>(`${B}/modules/${id}/lifecycle`, { version, action, reason }, w(ws)),
  revokeModule: (ws: string, id: string, reason: string, version?: string) => apiClient.post<any>(`${B}/modules/${id}/revoke`, { reason, version }, w(ws)),

  compatibility: (ws: string, body: { asset_id: string; finding_id?: string; campaign_id?: string; environment: string; include_incompatible: boolean }) =>
    apiClient.post<{ items: Compat[]; total: number }>(`${B}/compatibility`, body, w(ws)),
  preconditions: (ws: string, body: Record<string, any>) => apiClient.post<PreAnalysis & { module_id: string; version: string; environment_problem: string | null }>(`${B}/preconditions`, body, w(ws)),
  validateInput: (ws: string, body: { module_id: string; version?: string; input: any }) => apiClient.post<{ module_id: string; version: string; valid: boolean; errors: string[]; targets: { host: string; port: number | null }[] }>(`${B}/validate-input`, body, w(ws)),

  plans: (ws: string, p?: Q) => apiClient.get<Page<Plan>>(`${B}/plans`, w(ws, p)),
  plan: (ws: string, id: string) => apiClient.get<Plan>(`${B}/plans/${id}`, w(ws)),
  createPlan: (ws: string, body: Record<string, any>) => apiClient.post<Plan>(`${B}/plans`, body, w(ws)),
  validatePlan: (ws: string, id: string) => apiClient.post<PlanCheck>(`${B}/plans/${id}/validate`, {}, w(ws)),
  submitPlan: (ws: string, id: string) => apiClient.post<Plan>(`${B}/plans/${id}/submit`, {}, w(ws)),
  decidePlan: (ws: string, id: string, approve: boolean, comment: string) => apiClient.post<Plan>(`${B}/plans/${id}/decide`, { approve, comment }, w(ws)),
  cancelPlan: (ws: string, id: string, reason: string) => apiClient.post<Plan>(`${B}/plans/${id}/cancel`, { reason }, w(ws)),
  revisePlan: (ws: string, id: string) => apiClient.post<Plan>(`${B}/plans/${id}/revise`, {}, w(ws)),
  executePlan: (ws: string, id: string) => apiClient.post<{ plan_id: string; results: Result[] }>(`${B}/plans/${id}/execute`, {}, w(ws)),
  pathPlan: (ws: string, body: Record<string, any>) => apiClient.post<{ plan: Plan; covered_steps: { step: number; module_id: string; alternatives?: string[] }[]; uncovered_steps: { step: number; label: string; reason: string }[]; note: string }>(`${B}/graph/plan`, body, w(ws)),
  pathValidation: (ws: string, analysisId: string, pathId: string) => apiClient.get<PathValidation>(`${B}/graph/paths/${analysisId}/${pathId}`, w(ws)),

  results: (ws: string, p?: Q) => apiClient.get<Page<Result>>(`${B}/results`, w(ws, p)),
  result: (ws: string, id: string) => apiClient.get<Result>(`${B}/results/${id}`, w(ws)),
  resultEvidence: (ws: string, id: string) => apiClient.get<Record<string, any>>(`${B}/results/${id}/evidence`, w(ws)),
  audit: (ws: string, p?: Q) => apiClient.get<Page<AuditEvent>>(`${B}/audit`, w(ws, p)),
  verifyAudit: (ws: string) => apiClient.get<{ ok: boolean; checked: number; first_bad_seq: number | null; reason: string | null }>(`${B}/audit/verify`, w(ws)),
};

