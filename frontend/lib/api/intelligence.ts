import { apiClient } from './client';

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface IcAsset {
  asset_id: string;
  asset_type: string;
  canonical_key: string;
  display_name: string;
  lifecycle_status: string;
  first_seen: number;
  last_seen: number;
  attributes: Record<string, any>;
  finding_count?: number;
  identifiers?: { id_type: string; id_value: string }[];
  sources?: { source_engine: string; source_table: string; source_id: string; last_ingested_at: number }[];
  observations?: { observation_id: string; observed_at: number; attributes: Record<string, any> | null }[];
}

export interface IcFinding {
  finding_id: string;
  asset_id: string;
  category: string;
  title: string;
  description: string | null;
  severity: string;
  confidence: string;
  verification_status: string;
  lifecycle_status: string;
  source_engine: string;
  first_seen: number;
  last_seen: number;
  version: number;
  refs?: { ref_type: string; ref_value: string }[];
  occurrences?: { occurrence_id: string; observed_at: number; source_engine: string; source_table: string; source_id: string }[];
  history?: { from_status: string | null; to_status: string; actor: string; comment: string | null; created_at: number }[];
  evidence?: IcEvidence[];
  asset?: { asset_id: string; asset_type: string; display_name: string; canonical_key: string };
  allowed_transitions?: string[];
}

export interface IcEvidence {
  evidence_id: string;
  evidence_type: string;
  content_hash: string;
  size_bytes: number;
  truncated: number;
  collected_at: number;
  integrity_status: string;
  classification: string;
  content?: string;
  links?: { entity_kind: string; entity_id: string }[];
}

export interface IcGraph {
  root: string;
  nodes: { id: string; kind: 'asset' | 'finding'; type: string; label: string; status: string; severity?: string }[];
  edges: { rel_id: string; rel_type: string; source_id: string; target_id: string; status: string; confidence: number; first_observed: number; last_observed: number }[];
  truncated: boolean;
  limits: { depth: number; max_nodes: number; max_edges: number };
}

/** siorf/intelligence/risk.py ic_risk_policies row; `definition` is the validated policy document. */
export interface IcRiskPolicy {
  policy_version: number;
  description: string;
  definition: {
    factors: Record<string, { weight: number; map?: Record<string, number>; scale?: number; basis: string }>;
    levels: { min: number; level: string }[];
    min_completeness_for_final: number;
    asset: { method?: string; uplift_per_extra_finding: number; uplift_cap: number };
    not_modelled?: string[];
  };
  active: number;
  created_by: string;
  created_at: number;
}
export interface IcEntityCorrelation { group_id: string; rule_id: string; title: string; confidence: number; status: string; conflict: number | boolean }
export interface IcAiAuditRow { audit_id: string; actor: string; purpose: string; entity_kind: string | null; entity_id: string | null; provider: string; model: string | null; prompt_hash: string; outcome: string; error: string | null; latency_ms: number | null; created_at: number }
export interface IcRelationshipRegistry {
  registry_version: string | number;
  statuses: string[];
  confidence_policy_version: string | number;
  confidence_by_status: Record<string, number>;
  types: { rel_type: string; description: string; source_kinds: string[]; target_kinds: string[] }[];
}
export interface IcRelationship { rel_id: string; rel_type: string; source_kind: string; source_id: string; target_kind: string; target_id: string; status: string; confidence: number; valid_from: number | null; valid_to: number | null; first_observed: number; last_observed: number; created_at: number }

export interface IcBatch {
  batch_id: string;
  adapter_id: string;
  source_engine: string;
  status: 'running' | 'completed' | 'partial' | 'failed';
  started_at: number;
  completed_at: number | null;
  counts: Record<string, number>;
  errors: { source_id: string; error: string }[];
  replayed?: boolean;
}

export interface IcEvent {
  event_id: string;
  event_type: string;
  status: string;
  attempts: number;
  occurred_at: number;
  entity_kind: string;
  entity_id: string;
  correlation_id: string;
  last_error: string | null;
}

/** GET /events/{id}: the full outbox row. */
export interface IcEventDetail extends IcEvent {
  schema_version: number;
  source: string;
  trace_id: string;
  processed_at: number | null;
  next_attempt_at: number;
  payload: Record<string, any> | null;
}

export interface IcAssetHistory {
  asset_id: string;
  first_seen: number;
  last_seen: number;
  observations: { observation_id: string; observed_at: number; batch_id: string | null; attributes: Record<string, any> | null }[];
  sources: { source_engine: string; source_table: string; source_id: string; last_ingested_at: number }[];
}

export interface IcCheckpoint { workspace_id: string; adapter_id: string; high_water: number; batch_id: string | null; updated_at: number }

export interface IcOverview {
  workspace_id: string;
  assets_total: number;
  assets_by_type: Record<string, number>;
  findings_total: number;
  findings_active: number;
  findings_by_status: Record<string, number>;
  findings_by_severity: Record<string, number>;
  findings_verified: number;
  findings_unverified: number;
  relationships_total: number;
  relationships_by_status: Record<string, number>;
  evidence_total: number;
  evidence_integrity_failures: number;
  ingestion_batches: Record<string, number>;
  ingestion_success_rate: number | null;
  ingestion_failed: number;
  events_by_status: Record<string, number>;
  data_quality_issues: number;
  correlation_groups: number | null;
  high_risk_assets: number | null;
}

export interface IcAdapter {
  adapter_id: string;
  source_engine: string;
  source_table: string;
  workspace_scoped: boolean;
  requires_assign_unscoped: boolean;
  description: string;
}

export interface IcQuality {
  check: string;
  severity: string;
  count: number;
  capped: boolean;
  sample_ids: string[];
  description: string;
  recommended_action: string;
}

export interface IcRisk {
  assessment_id: string;
  entity_kind: 'asset' | 'finding';
  entity_id: string;
  policy_version: number;
  score: number | null;
  level: string;
  completeness: number;
  calculated_at: number;
  trigger: string;
  summary: string | null;
  entity?: { id: string; label: string; type?: string; severity?: string; status?: string; criticality?: string | null } | null;
  factors?: { factor: string; raw_value: string | null; normalized: number | null; weight: number; contribution: number | null; missing: number; basis: string }[];
  explanation?: string;
  provisional?: boolean;
}

export interface IcRiskOverview {
  policy_version: number;
  min_completeness_for_final: number;
  assets_by_level: Record<string, number>;
  findings_by_level: Record<string, number>;
  high_risk_assets: number;
  top_assets: IcRisk[];
  trend: { day: string; assessments: number; avg_score: number }[];
  trend_note: string;
}

export interface IcCorrelation {
  group_id: string;
  rule_id: string;
  rule_version: number;
  title: string;
  confidence: number;
  status: 'suggested' | 'confirmed' | 'rejected';
  conflict: number;
  conflict_detail: Record<string, unknown> | string | null;
  explanation: Record<string, unknown>;
  review_comment?: string | null;
  reviewed_by?: string | null;
  members?: { entity_kind: string; entity_id: string; role: string; label?: string }[];
}

export interface IcMerge {
  merge_id: string;
  primary_id: string;
  secondary_id: string;
  primary_name: string;
  secondary_name: string;
  primary_type: string;
  secondary_type: string;
  rule_id: string;
  confidence: number;
  status: 'suggested' | 'approved' | 'rejected' | 'reversed';
  explanation: Record<string, unknown>;
  decided_by: string | null;
  decision_comment: string | null;
}

export interface IcDqIssue {
  issue_id: string;
  check_id: string;
  entity_id: string;
  severity: string;
  description: string;
  recommended_action: string;
  status: 'open' | 'acknowledged' | 'resolved' | 'wont_fix';
  first_detected: number;
  last_detected: number;
  resolution_note: string | null;
}

export interface IcView { view_id: string; screen: string; name: string; definition: Record<string, any>; shared: number; owner: string }
export interface IcSettings { evidence_retention_days: number; stale_asset_days: number; ai_enabled: boolean }
export interface IcSource { source_table: string; scoped: boolean; adapter_id: string; owned_by_this_workspace: boolean | null; owner: string | null }
/** `source_missing`: nothing ever produced this data; `no_source_data`: source exists but is empty; `new_data`: more source rows than ingested. */
export type IcReadinessState = 'source_missing' | 'no_source_data' | 'owned_elsewhere' | 'ready' | 'new_data' | 'synced';
export interface IcReadinessItem {
  adapter_id: string; description: string; source_table: string; workspace_scoped: boolean; produced_by: string; ui_path: string;
  source_rows_available: number | null; records_ingested: number; pending_estimate: number; state: IcReadinessState; runnable: boolean;
  needs_assignment: boolean; owner: 'this_workspace' | 'another_workspace' | null; running: boolean; hint: string;
  last_batch: { status: string; started_at: number; completed_at: number | null } | null; last_ingested_at: number | null;
}
export interface IcReadiness {
  workspace_id: string; items: IcReadinessItem[];
  summary: { adapters: number; with_data: number; runnable: number; needs_assignment: number; total_available: number; total_ingested: number };
}
export interface IcRunAll { started: IcBatch[]; skipped: { adapter_id: string; state: string; reason: string }[] }
export interface IcPath { found: boolean; hops: number | null; nodes: IcGraph['nodes']; edges: IcGraph['edges']; weakest_confidence: number | null; note?: string }
export interface IcGraphSearchHit { id: string; kind: 'asset' | 'finding'; type: string; label: string; key?: string; severity?: string }
export interface IcRelHistory { relationship: IcGraph['edges'][number]; observations: { obs_id: string; observed_at: number; batch_id: string | null; source_engine: string; source_table: string; source_row_id: string; payload_hash: string }[]; observation_count: number }
export interface IcAi { kind: 'ai_generated'; verified: false; answer: string; provider: string; model: string | null; context_ids: string[]; unverified_citations: string[]; disclaimer: string }
export interface IcAiStatus { enabled: boolean; provider: string | null; model: string | null; ready: boolean; reason: string | null }
export interface IcOperations {
  healthy: boolean;
  problems: string[];
  events: { by_status: Record<string, number>; oldest_pending_age_s: number | null };
  event_loop: { running: boolean; interval_s?: number; last_run_at?: number | null; last_error?: string | null; runs?: number; note?: string };
  ingestion: { recent: { batch_id: string; adapter_id: string; status: string; started_at: number }[]; stuck_running: number; checkpoints: { adapter_id: string; high_water: number; updated_at: number }[] };
  data_quality: Record<string, number>;
  evidence: { by_storage: Record<string, number>; expired: number; encryption: { configured: boolean; usable: boolean; algorithm: string | null; note: string } };
  backend: string;
  telemetry: { scope: string; uptime_s: number; counters: Record<string, number>; timings: Record<string, { count: number; avg_ms: number | null; max_ms: number }> };
}
export interface IcIdentityOverview { total: number; by_workspace_role: Record<string, number>; by_platform_role: Record<string, number>; inactive: number; inactive_identities: { asset_id: string; name: string }[]; identities_with_findings: number; note: string }

type Q = Record<string, string | number | boolean | undefined>;
const B = '/intelligence';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export const INTELLIGENCE_PERMISSIONS = { read: 'intelligence:read', ingest: 'intelligence:ingest', triage: 'intelligence:triage' } as const;

export const intelligenceApi = {
  overview: (ws: string) => apiClient.get<IcOverview>(`${B}/overview`, w(ws)),
  dataQuality: (ws: string) => apiClient.get<IcQuality[]>(`${B}/data-quality`, w(ws)),
  assets: (ws: string, p?: Q) => apiClient.get<Page<IcAsset>>(`${B}/assets`, w(ws, p)),
  asset: (ws: string, id: string) => apiClient.get<IcAsset>(`${B}/assets/${id}`, w(ws)),
  findings: (ws: string, p?: Q) => apiClient.get<Page<IcFinding>>(`${B}/findings`, w(ws, p)),
  finding: (ws: string, id: string) => apiClient.get<IcFinding>(`${B}/findings/${id}`, w(ws)),
  setStatus: (ws: string, id: string, status: string, comment?: string, expected_version?: number) =>
    apiClient.patch<IcFinding>(`${B}/findings/${id}/status`, { status, comment, expected_version }, w(ws)),
  neighbors: (ws: string, id: string, p?: Q) => apiClient.get<IcGraph>(`${B}/graph/neighbors/${id}`, w(ws, p)),
  evidenceList: (ws: string, p?: Q) => apiClient.get<Page<IcEvidence>>(`${B}/evidence`, w(ws, p)),
  evidence: (ws: string, id: string) => apiClient.get<IcEvidence>(`${B}/evidence/${id}`, w(ws)),
  verifyEvidence: (ws: string, id: string) => apiClient.get<{ evidence_id: string; integrity_status: string }>(`${B}/evidence/${id}/integrity`, w(ws)),
  adapters: () => apiClient.get<{ items: IcAdapter[] }>(`${B}/ingestion/adapters`),
  /** What can be ingested right now and what to do next, per data source. */
  readiness: (ws: string) => apiClient.get<IcReadiness>(`${B}/ingestion/readiness`, w(ws)),
  /** Ingest every source that has data (sequentially, in the background). Unowned sources are only assigned when `assign_unscoped` is true. */
  runAll: (workspace_id: string, assign_unscoped: boolean) => apiClient.post<IcRunAll>(`${B}/ingestion/run-all`, { workspace_id, assign_unscoped }),
  jobs: (ws: string, p?: Q) => apiClient.get<Page<IcBatch>>(`${B}/ingestion/jobs`, w(ws, p)),
  runIngestion: (workspace_id: string, adapter_id: string, assign_unscoped: boolean) =>
    apiClient.post<IcBatch>(`${B}/ingestion/run`, { workspace_id, adapter_id, assign_unscoped }),
  retryJob: (ws: string, id: string, assign_unscoped: boolean) => apiClient.post<IcBatch>(`${B}/ingestion/jobs/${id}/retry`, {}, w(ws, { assign_unscoped })),
  events: (ws: string, p?: Q) => apiClient.get<Page<IcEvent>>(`${B}/events`, w(ws, p)),
  replayEvent: (ws: string, id: string) => apiClient.post<IcEvent>(`${B}/events/${id}/replay`, {}, w(ws)),
  event: (ws: string, id: string) => apiClient.get<IcEventDetail>(`${B}/events/${id}`, w(ws)),
  job: (ws: string, id: string) => apiClient.get<IcBatch>(`${B}/ingestion/jobs/${id}`, w(ws)),
  checkpoints: (ws: string) => apiClient.get<{ items: IcCheckpoint[] }>(`${B}/checkpoints`, w(ws)),

  // --- single-record views
  assetFindings: (ws: string, id: string, limit: number, offset: number) => apiClient.get<Page<IcFinding>>(`${B}/assets/${id}/findings`, w(ws, { limit, offset })),
  assetRelationships: (ws: string, id: string, depth: number, min_confidence: number) => apiClient.get<IcGraph>(`${B}/assets/${id}/relationships`, w(ws, { depth, min_confidence })),
  assetEvidence: (ws: string, id: string) => apiClient.get<IcEvidence[]>(`${B}/assets/${id}/evidence`, w(ws)),
  assetHistory: (ws: string, id: string) => apiClient.get<IcAssetHistory>(`${B}/assets/${id}/history`, w(ws)),
  findingEvidence: (ws: string, id: string) => apiClient.get<IcEvidence[]>(`${B}/findings/${id}/evidence`, w(ws)),

  // --- tenancy / checkpoints / settings / views
  sources: (ws: string) => apiClient.get<{ items: IcSource[] }>(`${B}/sources`, w(ws)),
  assignSource: (workspace_id: string, source_table: string, note?: string) => apiClient.post(`${B}/sources/assign`, { workspace_id, source_table, note }),
  releaseSource: (ws: string, table: string) => apiClient.delete(`${B}/sources/${table}`, w(ws)),
  resetCheckpoint: (ws: string, adapter: string) => apiClient.delete(`${B}/checkpoints/${adapter}`, w(ws)),
  runResumable: (workspace_id: string, adapter_id: string, assign_unscoped: boolean) =>
    apiClient.post<IcBatch>(`${B}/ingestion/run`, { workspace_id, adapter_id, assign_unscoped, resume: true }),
  settings: (ws: string) => apiClient.get<IcSettings>(`${B}/settings`, w(ws)),
  setSetting: (ws: string, key: string, value: number | boolean) => apiClient.put<IcSettings>(`${B}/settings`, { key, value }, w(ws)),
  views: (ws: string, screen?: string) => apiClient.get<{ items: IcView[] }>(`${B}/views`, w(ws, { screen })),
  saveView: (ws: string, screen: string, name: string, definition: Record<string, any>, shared = false) => apiClient.post<IcView>(`${B}/views`, { screen, name, definition, shared }, w(ws)),
  deleteView: (ws: string, id: string) => apiClient.delete(`${B}/views/${id}`, w(ws)),

  // --- data quality workflow
  syncQuality: (ws: string) => apiClient.post(`${B}/data-quality/sync`, {}, w(ws)),
  qualityIssues: (ws: string, p?: Q) => apiClient.get<Page<IcDqIssue>>(`${B}/data-quality/issues`, w(ws, p)),
  updateIssue: (ws: string, id: string, status: IcDqIssue['status'], note?: string) => apiClient.patch<IcDqIssue>(`${B}/data-quality/issues/${id}`, { status, note }, w(ws)),

  // --- merges / correlation
  suggestMerges: (ws: string) => apiClient.post<{ candidates: number; created: number }>(`${B}/merges/suggest`, {}, w(ws)),
  merges: (ws: string, p?: Q) => apiClient.get<Page<IcMerge>>(`${B}/merges`, w(ws, p)),
  decideMerge: (ws: string, id: string, decision: 'approve' | 'reject' | 'reverse', comment: string) => apiClient.post<IcMerge>(`${B}/merges/${id}/decision`, { decision, comment }, w(ws)),
  correlationRules: () => apiClient.get<{ items: { rule_id: string; version: number; description: string; confidence: number }[] }>(`${B}/correlation/rules`),
  runCorrelation: (ws: string) => apiClient.post<{ created: number; updated: number }>(`${B}/correlation/run`, {}, w(ws)),
  entityCorrelations: (ws: string, kind: 'asset' | 'finding', id: string) => apiClient.get<{ items: IcEntityCorrelation[] }>(`${B}/correlation/entity/${kind}/${id}`, w(ws)),
  riskPolicies: () => apiClient.get<{ items: IcRiskPolicy[] }>(`${B}/risk/policies`),
  createRiskPolicy: (description: string, definition: Record<string, any>) => apiClient.post<{ policy_version: number; active: number }>(`${B}/risk/policies`, { description, definition }),
  activateRiskPolicy: (version: number) => apiClient.post<{ policy_version: number; active: number; note: string }>(`${B}/risk/policies/${version}/activate`, {}),
  aiAudit: (ws: string, limit = 50) => apiClient.get<{ items: IcAiAuditRow[] }>(`${B}/ai/audit`, w(ws, { limit })),
  relationshipTypes: () => apiClient.get<IcRelationshipRegistry>(`${B}/graph/relationship-types`),
  relationships: (ws: string, p?: Q) => apiClient.get<Page<IcRelationship>>(`${B}/graph/relationships`, w(ws, p)),
  correlations: (ws: string, p?: Q) => apiClient.get<Page<IcCorrelation>>(`${B}/correlation/groups`, w(ws, p)),
  correlation: (ws: string, id: string) => apiClient.get<IcCorrelation>(`${B}/correlation/groups/${id}`, w(ws)),
  reviewCorrelation: (ws: string, id: string, decision: 'confirm' | 'reject' | 'reopen', comment?: string) => apiClient.post<IcCorrelation>(`${B}/correlation/groups/${id}/review`, { decision, comment }, w(ws)),

  // --- risk
  riskOverview: (ws: string) => apiClient.get<IcRiskOverview>(`${B}/risk/overview`, w(ws)),
  risks: (ws: string, p?: Q) => apiClient.get<Page<IcRisk>>(`${B}/risk/assessments`, w(ws, p)),
  risk: (ws: string, id: string) => apiClient.get<IcRisk>(`${B}/risk/assessments/${id}`, w(ws)),
  riskHistory: (ws: string, kind: 'asset' | 'finding', id: string) => apiClient.get<{ items: Pick<IcRisk, 'assessment_id' | 'score' | 'level' | 'completeness' | 'calculated_at' | 'trigger'>[] }>(`${B}/risk/history/${kind}/${id}`, w(ws)),
  recalcRisk: (ws: string) => apiClient.post<{ findings_scored: number; findings_changed: number; assets_changed: number }>(`${B}/risk/recalculate`, {}, w(ws)),
  setCriticality: (ws: string, assetId: string, criticality: string | null) => apiClient.put(`${B}/assets/${assetId}/criticality`, { criticality }, w(ws)),

  // --- graph analysis
  graphSearch: (ws: string, q: string) => apiClient.get<{ items: IcGraphSearchHit[] }>(`${B}/graph/search`, w(ws, { q })),
  graphPath: (ws: string, from_id: string, to_id: string, max_depth = 3) => apiClient.get<IcPath>(`${B}/graph/path`, w(ws, { from_id, to_id, max_depth })),
  graphQuery: (ws: string, p?: Q) => apiClient.get<IcGraph & { limit: number }>(`${B}/graph/query`, w(ws, p)),
  relationshipHistory: (ws: string, id: string) => apiClient.get<IcRelHistory>(`${B}/graph/relationships/${id}/history`, w(ws)),

  // --- operations / evidence / identities / AI
  operations: (ws: string) => apiClient.get<IcOperations>(`${B}/operations`, w(ws)),
  dispatchEvents: (ws: string) => apiClient.post<{ processed: number; retried: number; dead: number }>(`${B}/events/dispatch`, {}, w(ws)),
  retention: (ws: string, dry_run: boolean) => apiClient.post<{ retention_days: number; dry_run: boolean; evidence_affected: number; kept_because: string }>(`${B}/evidence/retention`, {}, w(ws, { dry_run })),
  evidenceDownloadPath: (id: string) => `${B}/evidence/${id}/download`,
  identityOverview: (ws: string) => apiClient.get<IcIdentityOverview>(`${B}/identities/overview`, w(ws)),
  aiStatus: (ws: string) => apiClient.get<IcAiStatus>(`${B}/ai/status`, w(ws)),
  aiAsk: (ws: string, purpose: 'explain_finding' | 'summarize_asset', entity_id: string) => apiClient.post<IcAi>(`${B}/ai/ask`, { purpose, entity_id }, w(ws)),
};
