import { apiClient } from './client';
import type { Page } from './intelligence';

export interface IdPrincipal {
  node_key: string;
  provider: string;
  scope: string;
  kind: string;
  name: string;
  asset_id: string | null;
  attrs: Record<string, any>;
  collected_at: number;
  privileged: boolean | null;
}

export interface IdProviderHealth {
  provider: string;
  healthy: boolean;
  connectors: { connector: string; status: string; last_success: number | null; last_error: string | null; recent_jobs: { job_id: string; status: string; started_at: number | null; error: string | null }[] }[];
}
export interface IdEvidence { source: string; locator: string; collected_at: number; collector: string; scope: string }

export interface IdStep {
  index: number;
  edge_type: string;
  src: string;
  dst: string;
  src_name: string;
  dst_name: string;
  class: 'configured' | 'derived' | 'conditional' | 'inferred' | 'theoretical';
  status: string;
  conditions: string[];
  mechanism: string;
  evidence: IdEvidence | null;
}

export interface IdPath {
  path_id: string;
  start: string;
  start_name: string;
  target: string;
  target_name: string;
  capability: string;
  severity: string;
  capability_detail: string | null;
  hops: number;
  classification: string;
  weakest_edge: string;
  confidence: number;
  steps: IdStep[];
  prerequisites: string[];
  assumptions: string[];
  unresolved_conditions: string[];
  risk_factors: string[];
  remediation: string[];
  snapshot_id?: string;
}

export interface IdFinding {
  finding_key: string;
  rule_id: string;
  title: string;
  severity: string;
  principal: string;
  principal_name: string;
  resource: string;
  supporting: string[];
  explanation: string;
  remediation: string;
  evidence: IdEvidence[];
  status: string;
  first_seen: number;
  last_seen: number;
}

export interface IdEvaluation {
  evaluation_id: string;
  result: 'ALLOWED' | 'DENIED' | 'CONDITIONAL' | 'UNKNOWN' | 'NOT_EVALUATED';
  principal: string;
  action: string;
  resource: string;
  provider: string;
  trace: string[];
  policy_refs: string[];
  conditions: string[];
  unresolved: string[];
  unresolved_context: string[];
  evidence: IdEvidence[];
  confidence: number;
}

export interface IdDetail {
  key: string;
  kind: string;
  name: string;
  provider: string;
  attrs: Record<string, any>;
  evidence: IdEvidence | null;
  groups: { key: string; name: string }[];
  capabilities_held_directly: { capability: string; severity: string; detail: string }[];
  policies: { via: string; inherited: boolean; role: string; scope: string | null; policy: string; name: string | null; kind: string | null; document_available: boolean; statements: any[]; evidence: IdEvidence | null }[];
  relationships: { type: string; direction: string; other: string; other_name: string | null; status: string; conditions: string[]; evidence: IdEvidence | null }[];
  caveats: string[];
}

export interface IdBlast {
  blast_id: string;
  start_name: string;
  counts: Record<string, number>;
  reachable_identities: { identity: string; name: string; kind: string; level: string; hops: number; weakest_edge: string; via: string[] }[];
  privileged_reachable: { name: string; level: string }[];
  permission_scopes: { holder: string; level: string; effect?: string; services?: string[]; actions?: string[]; verbs?: string[]; resources?: string[]; scope?: string; policy?: string; unbounded: boolean }[];
  unbounded_scopes: number;
  unknown: string[];
  coverage_note: string;
}

export interface IdSimulation {
  sim_id: string;
  applied: string[];
  before_paths: number;
  after_paths: number;
  eliminated: IdPath[];
  remaining: IdPath[];
  new: IdPath[];
  weakened: { before: IdPath; after: IdPath }[];
  operational_impact: { principal: string; name: string; lost_policies: string[]; lost_capabilities: string[]; lost_groups?: string[]; detached?: string[]; impact: string }[];
  live_systems_modified: false;
  note: string;
  snapshot_id?: string;
  comparison_incomplete?: boolean;
  warning?: string | null;
}

/** GET /simulations/{id}: the stored result plus what was asked for. */
export interface IdSimulationRecord extends IdSimulation { changes: IdChange[]; created_at: number; created_by: string }
export type IdComparison = Pick<IdSimulation, 'sim_id' | 'before_paths' | 'after_paths' | 'eliminated' | 'remaining' | 'new' | 'weakened' | 'operational_impact' | 'live_systems_modified' | 'comparison_incomplete' | 'warning'>;
export interface IdGraphNode { node_key: string; provider: string; scope: string; kind: string; name: string; asset_id: string | null; collected_at: number }
export interface IdGraphEdge { edge_type: string; src: string; dst: string; provider: string; scope: string; status: string; method: string; conditions: string[]; detail: Record<string, any>; evidence: IdEvidence | null; collected_at: number }
export interface IdAiAnswer { kind: 'ai_generated'; verified: false; purpose: string; entity_id: string; answer: string; provider: string; model: string | null; context_ids: string[]; unverified_citations: string[]; disclaimer: string }

export interface IdConnector { connector_id: string; provider: string; name: string; mode: 'import' | 'live'; scope: string | null; config: Record<string, any>; credential_ref: string | null; status: string; last_validated: number | null; last_success: number | null; last_error: string | null }
export interface IdJob { job_id: string; connector_id: string; status: 'running' | 'completed' | 'failed'; started_at: number; completed_at: number | null; counts: Record<string, any>; warnings: string[]; caveats: string[]; error: string | null; replayed?: boolean }
export interface IdSnapshot { snapshot_id: string; label: string | null; digest: string; counts: Record<string, number>; created_at: number; reused?: boolean }
export interface IdGraph { snapshot_id: string | null; start: string; nodes: { key: string; kind: string; name: string; provider: string }[]; edges: { type: string; src: string; dst: string; status: string; method: string; conditions: string[]; evidence: IdEvidence | null; mechanism?: string }[]; truncated: boolean; limits: { depth: number; max_nodes: number } }

export interface IdOverview {
  workspace_id: string;
  identities_total: number;
  service_accounts: number;
  groups_and_roles: number;
  nodes_by_provider_kind: Record<string, number>;
  privileged_identities: number | null;
  connectors: number;
  providers_connected: string[];
  configured_relationships: number;
  conditional_relationships: number;
  relationship_note: string;
  attack_paths: number | null;
  attack_paths_by_classification: Record<string, number> | null;
  high_risk_findings: number | null;
  findings_by_severity: Record<string, number> | null;
  collection_failures_7d: number;
  data_freshness: { connector: string; provider: string; last_success: number | null; age_s: number | null }[];
  snapshot: { snapshot_id: string; created_at: number; counts: Record<string, number> } | null;
  analysed: boolean;
}

export interface IdTask { task_id: string; kind: string; status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'dead'; attempts: number; max_attempts: number; cancel_requested: number; created_at: number; started_at: number | null; completed_at: number | null; error: string | null; progress: { stage?: string; attempt?: number }; result: Record<string, any> | null; params: Record<string, any>; replayed?: boolean }

export interface IdChange { op: 'remove_membership' | 'detach_policy' | 'remove_trust' | 'disable_principal' | 'remove_edge' | 'scope_policy'; [k: string]: any }

type Q = Record<string, string | number | boolean | undefined>;
const B = '/identity';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export const IDENTITY_PERMISSIONS = { read: 'identity:read', collect: 'identity:collect', analyze: 'identity:analyze' } as const;

export const identityApi = {
  overview: (ws: string) => apiClient.get<IdOverview>(`${B}/overview`, w(ws)),
  providers: (ws: string) => apiClient.get<{ items: { provider: string; collector: boolean; scope: string; connectors: string[] }[]; not_implemented: string[] }>(`${B}/providers`, w(ws)),
  principals: (ws: string, p?: Q) => apiClient.get<Page<IdPrincipal> & { privileged_note: string | null }>(`${B}/principals`, w(ws, p)),
  detail: (ws: string, key: string) => apiClient.get<IdDetail>(`${B}/principals/detail`, w(ws, { key })),
  risk: (ws: string, key: string) => apiClient.get<{ key: string; paths: { items: IdPath[]; total: number }; findings: IdFinding[] }>(`${B}/principals/risk`, w(ws, { key })),
  evaluate: (ws: string, principal: string, action: string, resource: string, context: Record<string, any>) => apiClient.post<IdEvaluation>(`${B}/permissions/evaluate`, { principal, action, resource, context }, w(ws)),
  evaluation: (ws: string, id: string) => apiClient.get<IdEvaluation>(`${B}/permissions/evaluations/${id}`, w(ws)),
  providerHealth: (ws: string, provider: string) => apiClient.get<IdProviderHealth>(`${B}/providers/${provider}/health`, w(ws)),
  provider: (ws: string, provider: string) => apiClient.get<{ provider: string; connectors: IdConnector[]; nodes: { total?: number; items?: IdPrincipal[] } }>(`${B}/providers/${provider}`, w(ws)),
  analyze: (ws: string, start?: string, snapshot_id?: string) => apiClient.post<{ snapshot_id: string; paths: number; paths_by_classification: Record<string, number>; privilege_findings: number; strongly_connected_components: string[][]; centrality: any; derived_edges: number }>(`${B}/attack-paths/analyze`, { start, snapshot_id }, w(ws)),
  paths: (ws: string, p?: Q) => apiClient.get<Page<IdPath> & { snapshot_id: string | null; note?: string }>(`${B}/attack-paths`, w(ws, p)),
  path: (ws: string, id: string) => apiClient.get<IdPath>(`${B}/attack-paths/${id}`, w(ws)),
  findings: (ws: string, p?: Q) => apiClient.get<Page<IdFinding>>(`${B}/privileges/findings`, w(ws, p)),
  blast: (ws: string, start: string, snapshot_id?: string) => apiClient.post<IdBlast>(`${B}/blast-radius/analyze`, { start, snapshot_id }, w(ws)),
  simulate: (ws: string, changes: IdChange[], snapshot_id?: string) => apiClient.post<IdSimulation>(`${B}/simulations`, { changes, snapshot_id }, w(ws)),
  simulation: (ws: string, id: string) => apiClient.get<IdSimulationRecord>(`${B}/simulations/${encodeURIComponent(id)}`, w(ws)),
  comparison: (ws: string, id: string) => apiClient.get<IdComparison>(`${B}/simulations/${encodeURIComponent(id)}/comparison`, w(ws)),
  principalPermissions: (ws: string, key: string) => apiClient.get<Pick<IdDetail, 'key' | 'capabilities_held_directly' | 'policies' | 'groups' | 'caveats'>>(`${B}/principals/permissions`, w(ws, { key })),
  principalRelationships: (ws: string, key: string) => apiClient.get<Pick<IdDetail, 'key' | 'relationships'>>(`${B}/principals/relationships`, w(ws, { key })),
  graphNodes: (ws: string, p?: Q) => apiClient.get<Page<IdGraphNode>>(`${B}/graph/nodes`, w(ws, p)),
  graphEdges: (ws: string, p?: Q) => apiClient.get<Page<IdGraphEdge>>(`${B}/graph/edges`, w(ws, p)),
  finding: (ws: string, key: string) => apiClient.get<IdFinding>(`${B}/privileges/findings/${encodeURIComponent(key)}`, w(ws)),
  /** Needs identity:analyze and `ai_enabled` for the workspace; the answer is never stored in any record. */
  aiExplain: (ws: string, purpose: 'explain_attack_path' | 'explain_privilege_finding', entity_id: string) => apiClient.post<IdAiAnswer>(`${B}/ai/explain`, { purpose, entity_id }, { ...w(ws), timeout: 120_000 }),
  job: (ws: string, id: string) => apiClient.get<IdJob>(`${B}/jobs/${encodeURIComponent(id)}`, w(ws)),
  snapshots: (ws: string) => apiClient.get<{ items: IdSnapshot[] }>(`${B}/graph/snapshots`, w(ws)),
  createSnapshot: (ws: string, label?: string) => apiClient.post<IdSnapshot>(`${B}/graph/snapshots`, { label }, w(ws)),
  graph: (ws: string, start: string, depth: number, include_derived: boolean, snapshot_id?: string) => apiClient.post<IdGraph>(`${B}/graph/query`, { start, depth, include_derived, snapshot_id }, w(ws)),
  connectors: (ws: string) => apiClient.get<{ items: IdConnector[] }>(`${B}/connectors`, w(ws)),
  createConnector: (ws: string, body: { provider: string; name: string; mode: string; scope?: string; config?: Record<string, any>; credential_ref?: string }) => apiClient.post<IdConnector>(`${B}/connectors`, body, w(ws)),
  validate: (ws: string, id: string) => apiClient.post<{ ok: boolean; checks: { check: string; ok: boolean; detail: any }[]; least_privilege: string | null }>(`${B}/connectors/${id}/validate`, {}, w(ws)),
  collect: (ws: string, id: string, payload: unknown) => apiClient.post<IdJob>(`${B}/connectors/${id}/collect`, { payload }, w(ws)),
  submitTask: (ws: string, body: { kind: 'collect' | 'analyze' | 'blast' | 'simulate'; connector_id?: string; payload?: unknown; snapshot_id?: string; start?: string; changes?: IdChange[]; idempotency_key?: string }) => apiClient.post<IdTask>(`${B}/tasks`, body, w(ws)),
  tasks: (ws: string, p?: Q) => apiClient.get<{ items: IdTask[] }>(`${B}/tasks`, w(ws, p)),
  task: (ws: string, id: string) => apiClient.get<IdTask>(`${B}/tasks/${id}`, w(ws)),
  cancelTask: (ws: string, id: string) => apiClient.post<IdTask>(`${B}/tasks/${id}/cancel`, {}, w(ws)),
  jobs: (ws: string, id: string) => apiClient.get<{ items: IdJob[] }>(`${B}/connectors/${id}/jobs`, w(ws)),
};
