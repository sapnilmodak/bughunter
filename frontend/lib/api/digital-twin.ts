import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

/** Mirrors siorf/api/routers/digital_twin.py (/api/v1/digital-twin). Phase 7 Stage 2 surface only:
 *  predictive risk / propagation / forecasting (twin_risk.py, propagation.py, forecasting.py),
 *  twin blast radius (twin_blast_radius.py) and critical-asset designation (critical_assets.py).
 *  Add further digital-twin endpoints at the END of this file — other agents are building the
 *  remaining /digital-twin/* screens in parallel against this same file. */

type Q = Record<string, string | number | boolean | undefined>;
const B = '/digital-twin';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export interface DtListResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface DtTwin {
  twin_id: string;
  name: string;
  description: string | null;
  twin_type: string;
  asset_scope: Record<string, any>;
  data_sources: string[];
  model_version: number;
  archived: boolean;
  created_by: string;
  created_at: number;
  updated_by: string;
  updated_at: number;
}

/* ---------------------------------------------------------------- Predictive Risk (spec 33.5) ---------------------------------------------------------------- */

/** siorf.intelligence.risk.score_factors row shape — the EXACT per-factor explainability breakdown
 *  (see siorf/digital_twin/twin_risk.py's TWIN_RISK_POLICY). `missing: 1` means this factor had no
 *  evidence and was excluded from the score, never treated as 0. */
export interface DtRiskFactorRow {
  factor: string;
  raw_value: string | null;
  normalized: number | null;
  weight: number;
  contribution: number | null;
  missing: 0 | 1;
  basis: string;
}

export interface DtRiskAssessment {
  risk_id: string;
  twin_id: string;
  entity_kind: string;
  entity_id: string;
  score: number | null;
  level: string;
  completeness: number;
  factors: DtRiskFactorRow[];
  methodology_version: string;
  policy_digest: string;
  /** Always a real string (siorf.digital_twin.quality.ModelQualityService._control_coverage never
   *  returns None for this), explaining how the control_coverage_gap factor was/wasn't computed. */
  control_coverage_note: string | null;
  computed_at: number;
}

export type DtRiskTrends =
  | { status: 'insufficient_data'; sample_count: number; minimum_required: number; reason: string }
  | {
      status: 'ok';
      sample_count: number;
      series: Array<{ computed_at: number; entity_kind: string; entity_id: string; score: number; level: string }>;
      delta: number;
      direction: 'up' | 'down' | 'flat';
    };

export interface DtPropagationResultRow {
  entity_kind: string;
  entity_id: string;
  propagated_score: number;
  hop_distance: number;
  /** Every distinct immediate predecessor that reaches this entity at its shortest hop distance
   *  (siorf/digital_twin/propagation.py's no-double-counting rule) — not every path, deduplicated. */
  paths_contributing: string[];
}

export type DtPropagationResult =
  | { status: 'insufficient_data'; reason: string }
  | {
      status: 'ok';
      run_id: string;
      twin_id: string;
      source_entity_kind: string;
      source_entity_id: string;
      source_score: number;
      attenuation_factor: number;
      max_hops: number;
      results: DtPropagationResultRow[];
      /** A cycle-presence signal / upper bound, not a minimal cycle-basis count — shown as-is, never hidden. */
      cycles_detected: number;
      computed_at: number;
    };

/** siorf/digital_twin/forecasting.py SUPPORTED_METRICS — exactly these, in this order. */
export const DT_FORECAST_METRICS = [
  'control_coverage_pct',
  'risk_score',
  'exposure_count',
  'vulnerability_count',
  'identity_privilege_count',
] as const;
export type DtForecastMetric = (typeof DT_FORECAST_METRICS)[number];

export interface DtForecastConfidenceInterval {
  lower: number;
  upper: number;
  approximate: boolean;
  method: string;
}

export interface DtForecastBacktest {
  held_out_index: number;
  predicted: number;
  actual: number;
  abs_error: number;
  pct_error: number | null;
}

export interface DtForecast {
  forecast_id: string;
  twin_id?: string;
  metric: string;
  status: 'insufficient_data' | 'forecast';
  sample_count: number;
  forecast_value: number | null;
  confidence_interval: DtForecastConfidenceInterval | null;
  methodology_version: string;
  backtest_summary: DtForecastBacktest | null;
  computed_at: number;
  /** Only present on the create (POST) response, not on list items. */
  source?: string;
  reason?: string;
}

/* ---------------------------------------------------------------- Blast Radius Explorer (spec 33.6) ---------------------------------------------------------------- */

/** siorf/digital_twin/twin_blast_radius.py ENTITY_KINDS. */
export const DT_BLAST_RADIUS_ENTITY_KINDS = ['asset', 'identity', 'business_service', 'network_segment', 'cloud_environment'] as const;
export type DtBlastRadiusEntityKind = (typeof DT_BLAST_RADIUS_ENTITY_KINDS)[number];

/** `result` is one of 4 real shapes, dispatched by the backend: not_modeled / insufficient_data
 *  (both carry `status` + `reason`), or a real engine result with no `status` key at all — either
 *  identity-graph `{reach, scopes, unknown, ...}` (identity_graph engine, identity entity) or
 *  `{analysis_id, paths, by_level, ..., note}` (identity_graph engine, asset fallback) or
 *  `{correlation, behaviors, analysis, paths, confidence_note}` (malware_correlation engine). Kept
 *  loose/defensive here on purpose — read the literal fields present rather than assuming one shape. */
export type DtBlastRadiusResult = Record<string, any> & { status?: 'not_modeled' | 'insufficient_data'; reason?: string };

export interface DtBlastRadiusAssessment {
  assessment_id: string;
  twin_id: string;
  entity_kind: string;
  entity_id: string;
  underlying_engine: 'identity_graph' | 'malware_correlation' | null;
  confidence: number | null;
  created_at: number;
  result: DtBlastRadiusResult;
}

/* ---------------------------------------------------------------- Crown Jewel Protection Center (spec 33.10) ---------------------------------------------------------------- */

/** siorf/digital_twin/critical_assets.py DESIGNATION_SOURCES. `analyst_designated` is a human
 *  judgment call (rationale required); the other four are auto-suggested sources that the backend
 *  independently RE-VERIFIES against a real row (`signal_id`) before accepting them — never taken
 *  on the caller's word. That distinction must stay visible in the UI, not just color-coded. */
export const DT_CRITICAL_ASSET_SOURCES = [
  'analyst_designated',
  'business_service_criticality',
  'data_sensitivity',
  'dependency_importance',
  'identity_privilege',
] as const;
export type DtCriticalAssetSource = (typeof DT_CRITICAL_ASSET_SOURCES)[number];
export const DT_CRITICAL_ASSET_AUTO_SOURCES = DT_CRITICAL_ASSET_SOURCES.filter((s) => s !== 'analyst_designated') as DtCriticalAssetSource[];

/** What signal_id must reference, and what the backend re-verifies about it, for each auto-suggested
 *  source (siorf/digital_twin/critical_assets.py::_verify_signal) — shown to the analyst in the form
 *  so they pick a signal_id the backend will actually accept, instead of guessing. */
export const DT_CRITICAL_ASSET_SOURCE_HELP: Record<DtCriticalAssetSource, string> = {
  analyst_designated: 'A human judgment call — accepted on your word, but a rationale is required.',
  business_service_criticality: "signal_id must be a business service's service_id in this twin, and the backend re-reads its criticality to confirm it is actually high/critical.",
  data_sensitivity: "signal_id must be a business service's service_id in this twin, and the backend re-reads it to confirm a data_sensitivity value is actually recorded.",
  dependency_importance: "signal_id must be a dependency_id in this twin, and the backend re-reads it to confirm it is classified 'primary' and its target matches this designation.",
  identity_privilege: "signal_id must be an exposure_id in this twin, and the backend re-reads it to confirm its category is 'excessive_privilege' and it affects this designation's target.",
};

export interface DtCriticalAssetDesignateBody {
  target_kind: 'asset' | 'business_service';
  target_id: string;
  source: DtCriticalAssetSource;
  rationale?: string;
  signal_id?: string;
}

export interface DtCriticalAsset {
  designation_id: string;
  twin_id: string;
  target_kind: string;
  target_id: string;
  designation_source: DtCriticalAssetSource;
  rationale: string | null;
  created_by: string;
  created_at: number;
  /** Only present on the create (POST) response: the real signal row the backend re-verified. */
  signal_basis?: Record<string, any> | null;
  /** Only present on list items: already-joined context, never re-fetched per row. */
  business_context?: { kind: string; service?: Record<string, any> | null; depended_on_by?: Record<string, any>[] };
  exposure_summary?: { total: number; by_severity_status: Record<string, any>[] };
  control_coverage?: { pct: number | null; note: string };
}

/* ---------------------------------------------------------------- Command Center / Model Quality & Sync / Historical Timeline (spec 33.1, 33.11, 33.9) ---------------------------------------------------------------- */

export interface CreateTwinInput {
  name: string;
  description?: string | null;
  twin_type: string;
  asset_scope?: Record<string, any> | null;
  data_sources?: string[] | null;
}

export interface DtAsset {
  asset_id: string;
  asset_type: string;
  display_name: string;
  criticality?: string | null;
  lifecycle_status?: string | null;
  attributes?: Record<string, any>;
  [key: string]: any;
}

export interface DtAssetsResponse {
  twin_id: string;
  total: number;
  items: DtAsset[];
}

export interface DtRelationship {
  rel_type: string;
  source_id: string;
  target_id: string;
  [key: string]: any;
}

export interface DtRelationshipsResponse {
  twin_id: string;
  total: number;
  items: DtRelationship[];
}

/** Every metric is a REAL number or `null` ("UNKNOWN") — `methodology` names why for every field,
 *  including the ones that are None BY DESIGN (no independent expected-population source exists).
 *  Render `null` as an explicit "UNKNOWN" state, never a blank or a fabricated 0/100
 *  (siorf/digital_twin/quality.py ModelQualityService.assess). */
export interface DtQualityAssessment {
  assessment_id: string;
  twin_id: string;
  computed_at: number;
  methodology_version: string;
  scope_asset_count: number;
  asset_inventory_completeness: number | null;
  identity_completeness: number | null;
  network_topology_completeness: number | null;
  control_coverage_pct: number | null;
  evidence_completeness: number | null;
  data_freshness_days: number | null;
  source_reliability: number | null;
  conflicting_observation_rate: number | null;
  methodology: {
    asset_inventory_completeness: string;
    identity_completeness: string;
    network_topology_completeness: string;
    control_coverage_pct: string;
    evidence_completeness: string;
    data_freshness_days: string;
    source_reliability: string;
    conflicting_observation_rate: string;
  };
}

/** siorf/digital_twin/sync.py TwinSyncService.run_sync/get_sync. NOTE: there is no list-sync-jobs
 *  route wired on the router (TwinSyncService.list_syncs exists on the service but is unreachable
 *  via this API) — only the just-triggered job (with its conflicts inline) is ever available here. */
export interface DtSyncConflict {
  conflict_id: string;
  sync_id: string;
  entity_kind: string;
  entity_id: string;
  field: string;
  observed_value: string;
  existing_value: string;
  source_a: string;
  source_b: string;
  resolution: 'unresolved' | 'kept_existing' | 'kept_new' | 'manual' | string;
  created_at: number;
}

export interface DtSyncJob {
  sync_id: string;
  twin_id: string;
  status: 'running' | 'completed' | 'failed' | string;
  started_at: number;
  finished_at: number | null;
  sources_synced: string[];
  entities_seen: number;
  relationships_seen: number;
  conflicts_found: number;
  error: string | null;
  created_by: string;
  conflicts: DtSyncConflict[];
}

/** siorf/digital_twin/exposure.py CATEGORIES / STATUSES. */
export type DtExposureCategory =
  | 'public_service'
  | 'vulnerable_asset'
  | 'excessive_privilege'
  | 'unnecessary_trust'
  | 'weak_segmentation'
  | 'missing_control'
  | 'missing_telemetry'
  | 'unverified_control'
  | 'critical_dependency'
  | 'configuration_drift'
  | 'stale_assessment'
  | string;

export interface DtExposure {
  exposure_id: string;
  twin_id: string;
  category: DtExposureCategory;
  affected_entity_kind: string;
  affected_entity_id: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | string;
  confidence: 'low' | 'medium' | 'high' | string;
  evidence_refs: string[];
  business_context: Record<string, any> | null;
  recommended_mitigation: string | null;
  status: 'open' | 'acknowledged' | 'resolved' | string;
  created_at: number;
  updated_at: number;
}

export type DtExposuresResponse = DtListResponse<DtExposure>;

/** siorf/digital_twin/snapshot.py TwinSnapshotService. A snapshot is one rs_graphs row (Phase 3's
 *  content-addressed graph store) plus twin-specific metadata — not a second storage format. */
export interface DtSnapshot {
  dt_snapshot_id: string;
  twin_id?: string;
  rs_graph_id: string;
  label: string | null;
  asset_count: number;
  relationship_count: number;
  control_coverage_summary: { control_coverage_pct: number | null; note: string; graph_reused?: boolean } | Record<string, any>;
  created_by: string;
  created_at: number;
}

export interface DtSnapshotCompareAssetRef {
  asset_id: string;
  display_name: string | null;
}

export interface DtSnapshotCompareAssetChange {
  asset_id: string;
  display_name: string | null;
  from: { criticality: string | null; lifecycle_status: string | null };
  to: { criticality: string | null; lifecycle_status: string | null };
}

export interface DtSnapshotCompareRelRef {
  rel_type: string;
  source_id: string;
  target_id: string;
}

/** Exact return shape of TwinSnapshotService.compare_snapshots — a real diff over the two
 *  referenced rs_graphs blobs, not re-scoped to either twin's current asset_scope. */
export interface DtSnapshotCompareResult {
  snapshot_a: string;
  snapshot_b: string;
  graph_a: string;
  graph_b: string;
  assets_added: { total: number; items: DtSnapshotCompareAssetRef[] };
  assets_removed: { total: number; items: DtSnapshotCompareAssetRef[] };
  assets_changed: { total: number; items: DtSnapshotCompareAssetChange[] };
  relationships_added: { total: number; items: DtSnapshotCompareRelRef[] };
  relationships_removed: { total: number; items: DtSnapshotCompareRelRef[] };
}

export const digitalTwinApi = {
  listModels: (ws: string, params?: { twin_type?: string; include_archived?: boolean; limit?: number; offset?: number }) =>
    apiClient.get<DtListResponse<DtTwin>>(`${B}/models`, w(ws, params)),
  createModel: (ws: string, body: CreateTwinInput) => apiClient.post<DtTwin>(`${B}/models`, body, w(ws)),
  getModel: (ws: string, twinId: string) => apiClient.get<DtTwin>(`${B}/models/${twinId}`, w(ws)),

  // ---- Command Center: assets / relationships (scoped graph reads) ----
  listAssets: (ws: string, twinId: string, params?: { limit?: number; offset?: number }) =>
    apiClient.get<DtAssetsResponse>(`${B}/models/${twinId}/assets`, w(ws, params)),
  listRelationships: (ws: string, twinId: string, params?: { limit?: number; offset?: number }) =>
    apiClient.get<DtRelationshipsResponse>(`${B}/models/${twinId}/relationships`, w(ws, params)),

  // ---- Model Quality & Synchronization Center ----
  getQuality: (ws: string, twinId: string) => apiClient.get<DtQualityAssessment>(`${B}/models/${twinId}/quality`, w(ws)),
  triggerSync: (ws: string, twinId: string, sources?: string[]) =>
    apiClient.post<DtSyncJob>(`${B}/models/${twinId}/sync`, { sources: sources ?? null }, w(ws)),

  // ---- Exposures (confirmed exposures / control gaps surfaced on the Command Center) ----
  listExposures: (ws: string, twinId: string, params?: { category?: string; status?: string; limit?: number; offset?: number }) =>
    apiClient.get<DtExposuresResponse>(`${B}/models/${twinId}/exposures`, w(ws, params)),

  // ---- Historical Security Timeline ----
  listSnapshots: (ws: string, twinId: string, limit?: number) =>
    apiClient.get<{ items: DtSnapshot[] }>(`${B}/models/${twinId}/snapshots`, w(ws, { limit })).then((r) => asArray<DtSnapshot>(r)),
  createSnapshot: (ws: string, twinId: string, label?: string | null) =>
    apiClient.post<DtSnapshot>(`${B}/models/${twinId}/snapshots`, { label: label ?? null }, w(ws)),
  getSnapshot: (ws: string, snapshotId: string) => apiClient.get<DtSnapshot>(`${B}/snapshots/${snapshotId}`, w(ws)),
  compareSnapshots: (ws: string, snapshotA: string, snapshotB: string) =>
    apiClient.post<DtSnapshotCompareResult>(`${B}/snapshots/compare`, { snapshot_a: snapshotA, snapshot_b: snapshotB }, w(ws)),

  // ---- Predictive Risk Intelligence ----
  getRisk: (ws: string, twinId: string, entityKind: string, entityId: string) =>
    apiClient.get<DtRiskAssessment>(`${B}/models/${twinId}/risk`, w(ws, { entity_kind: entityKind, entity_id: entityId })),
  getRiskTrends: (ws: string, twinId: string, limit = 50) =>
    apiClient.get<DtRiskTrends>(`${B}/models/${twinId}/risk/trends`, w(ws, { limit })),
  propagateRisk: (
    ws: string,
    twinId: string,
    body: { source_entity_kind: string; source_entity_id: string; attenuation_factor: number; max_hops: number },
  ) => apiClient.post<DtPropagationResult>(`${B}/models/${twinId}/risk/propagate`, body, w(ws)),
  listForecasts: (ws: string, twinId: string, limit = 25) =>
    apiClient.get<{ items: DtForecast[] }>(`${B}/models/${twinId}/forecasts`, w(ws, { limit })).then((r) => asArray<DtForecast>(r)),
  createForecast: (ws: string, twinId: string, metric: DtForecastMetric) =>
    apiClient.post<DtForecast>(`${B}/models/${twinId}/forecasts`, { metric }, w(ws)),

  // ---- Blast Radius Explorer ----
  createBlastRadius: (ws: string, body: { twin_id: string; entity_kind: DtBlastRadiusEntityKind; entity_id: string }) =>
    apiClient.post<DtBlastRadiusAssessment>(`${B}/blast-radius`, body, w(ws)),
  getBlastRadius: (ws: string, assessmentId: string) => apiClient.get<DtBlastRadiusAssessment>(`${B}/blast-radius/${assessmentId}`, w(ws)),

  // ---- Crown Jewel Protection Center ----
  listCriticalAssets: (ws: string, twinId: string) =>
    apiClient.get<{ items: DtCriticalAsset[] }>(`${B}/models/${twinId}/critical-assets`, w(ws)).then((r) => asArray<DtCriticalAsset>(r)),
  designateCriticalAsset: (ws: string, twinId: string, body: DtCriticalAssetDesignateBody) =>
    apiClient.post<DtCriticalAsset>(`${B}/models/${twinId}/critical-assets`, body, w(ws)),
};

/* ================================================================================================
 * Below this line: What-if Simulation Studio (33.7) / Remediation Impact Center (33.8) /
 * AI Digital Twin Assistant (33.12) / Digital Twin Reports (33.13). Added at the end per this
 * file's own convention — do not restructure anything above.
 * ================================================================================================ */

// ---------------------------------------------------------------- 1. What-if Simulation Studio (spec 33.7)
// (siorf/digital_twin/simulation.py)
export interface DtScenario {
  scenario_type: string;
  supported: boolean;
  allowed_ops: string[];
  reason: string;
}

export const DT_SIMULATION_LIFECYCLE = [
  'draft', 'validating', 'queued', 'running', 'completed', 'review_required', 'reviewed',
  'archived', 'failed', 'cancelled', 'policy_blocked', 'timed_out', 'insufficient_data',
] as const;
/** Only a job in one of these statuses can be meaningfully cancelled - run_job executes
 * synchronously today (create+run happen in the same POST /simulations call), so by the time a job
 * is visible to this UI it has already reached a terminal status; Cancel is honestly disabled then. */
export const DT_SIMULATION_CANCELLABLE_FROM = new Set(['draft', 'validating', 'queued']);

export interface DtSimulationJob {
  job_id: string;
  twin_id: string;
  scenario_type: string;
  baseline_dt_snapshot_id: string;
  baseline_rs_graph_id: string;
  proposed_changes: Record<string, any>[];
  status: string;
  error: string | null;
  result_rs_analysis_id: string | null;
  created_by: string;
  created_at: number;
  finished_at: number | null;
}

/** Real shape of `siorf.reasoning.remediation.simulate_changes()`'s return value - the before/after
 * packaging `ReasoningService.simulate_whatif` stores verbatim into `rs_simulations.result`. */
export interface DtSimRunResult {
  applied: string[];
  paths_before: number;
  paths_after: number;
  eliminated: string[];
  remaining: string[];
  introduced: string[];
  introduced_summary: { path_key: string; goal: string; status: string }[];
  truncated_after: boolean;
  note: string;
}

export interface DtSimulationResults {
  job_id: string;
  status: string;
  available: boolean;
  reason?: string | null;
  error?: string | null;
  result_rs_analysis_id?: string;
  sim_id?: string;
  result?: DtSimRunResult;
  /** Spec section 21's required literal: all results are hypothetical until actual remediation and retest. */
  disclaimer?: string;
}

export interface DtSimulationComparison {
  job_id: string;
  scenario_type: string;
  status: string;
  baseline_dt_snapshot_id: string;
  baseline_rs_graph_id: string;
  proposed_changes: Record<string, any>[];
  before_after: DtSimulationResults;
  disclaimer: string;
}

export const digitalTwinSimulationApi = {
  listScenarios: (ws: string) => apiClient.get<{ items: DtScenario[] }>(`${B}/scenarios`, w(ws)).then((r) => asArray<DtScenario>(r)),
  createSimulation: (ws: string, body: { twin_id: string; scenario_type: string; proposed_changes: Record<string, any>[]; baseline_dt_snapshot_id: string }) =>
    apiClient.post<DtSimulationJob>(`${B}/simulations`, body, w(ws)),
  getSimulation: (ws: string, jobId: string) => apiClient.get<DtSimulationJob>(`${B}/simulations/${jobId}`, w(ws)),
  cancelSimulation: (ws: string, jobId: string) => apiClient.post<DtSimulationJob>(`${B}/simulations/${jobId}/cancel`, {}, w(ws)),
  getSimulationResults: (ws: string, jobId: string) => apiClient.get<DtSimulationResults>(`${B}/simulations/${jobId}/results`, w(ws)),
  getSimulationComparison: (ws: string, jobId: string) => apiClient.get<DtSimulationComparison>(`${B}/simulations/${jobId}/comparison`, w(ws)),
};

// ---------------------------------------------------------------- 2. Remediation Impact Center (spec 33.8)
// (siorf/digital_twin/twin_remediation.py, prioritization.py)
export interface DtRemediationImpact {
  impact_id: string;
  twin_id: string;
  job_id: string | null;
  candidate_description: string;
  affected_asset_ids: string[];
  addressed_finding_ids: string[];
  reduced_exposure_summary: { paths_before: number; paths_after: number; eliminated: number; introduced: number; method: string };
  /** Always null today - TwinRemediationImpactService documents no confidence model exists yet. Show
   * "not available" literally, never a fabricated percentage. */
  confidence: number | null;
  methodology?: { baseline_scope: string; confidence: string };
  baseline_analysis_id?: string;
  sim_id?: string;
  created_at: number;
}

export interface DtRemediationFactor {
  factor: string;
  raw_value: unknown;
  normalized: number | null;
  weight: number;
  missing: 0 | 1;
  basis: string;
}

export interface DtRemediationRankedItem {
  impact_id_or_description: string;
  candidate_description: string | null;
  score: number | null;
  factors: DtRemediationFactor[];
  rank: number;
}

/** `insufficient_data` and "ranked with zero results" are different states - the backend never
 * returns an empty `ranked_items: []` as if ranking had succeeded with nothing to rank. */
export type DtRemediationRanking =
  | { status: 'insufficient_data'; reason: string }
  | { status: 'ok'; ranking_id: string; twin_id: string; methodology_version: string; ranked_items: DtRemediationRankedItem[]; computed_at: number };

export const digitalTwinRemediationApi = {
  createImpact: (ws: string, body: { twin_id: string; candidate_description: string; proposed_changes: Record<string, any>[]; job_id?: string | null }) =>
    apiClient.post<DtRemediationImpact>(`${B}/remediation/impact`, body, w(ws)),
  getImpact: (ws: string, impactId: string) => apiClient.get<DtRemediationImpact>(`${B}/remediation/impact/${impactId}`, w(ws)),
  /** Ranking from `RemediationPrioritizationService.rank` - NOT a comparison of caller-chosen
   * candidates. `compare_candidates` exists only as a service method on
   * `TwinRemediationImpactService`; no router in siorf/api/routers/digital_twin.py exposes it (no
   * `/remediation/candidates/compare` or similar route today), so this client does not call one. */
  listCandidates: (ws: string, twinId: string) => apiClient.get<DtRemediationRanking>(`${B}/remediation/candidates`, w(ws, { twin_id: twinId })),
};

// ---------------------------------------------------------------- 3. AI Digital Twin Assistant (spec 33.12)
// (siorf/digital_twin/ai_assistant.py)
/** Fixed, implemented questions this assistant can actually answer from real data. */
export const DT_AI_QUESTIONS = [
  'weakest_covered_critical_services',
  'top_remediation_candidates',
  'assets_with_stale_evidence',
  'snapshot_diff',
  'unresolved_detection_gaps',
] as const;
/** Structurally refused: the spec poses these, but no data model exists in this platform to answer
 * them from, so they are never faked - selecting one always returns status "not_modeled" with the
 * real reason, never a free-text apology. */
export const DT_AI_NOT_MODELED_QUESTIONS = ['network_segmentation_improvements', 'identity_permission_review'] as const;
export type DtAiQuestion = (typeof DT_AI_QUESTIONS)[number] | (typeof DT_AI_NOT_MODELED_QUESTIONS)[number];

export interface DtAiStatus {
  enabled: boolean;
  ready: boolean;
  provider: string | null;
  model: string | null;
  reason: string | null;
  prompt_version: string;
  questions: string[];
  not_modeled_questions: string[];
}

export interface DtAiAnswer {
  run_id: string;
  question: string;
  twin_id: string;
  kind: 'ai_generated';
  /** Always literally false - this assistant's output is never a verified fact. */
  verified: false;
  status: 'ok' | 'not_modeled' | 'insufficient_data' | 'disabled' | 'unavailable' | 'error' | 'invalid_output';
  output: Record<string, any> | null;
  reason: string | null;
  provider: string | null;
  model: string | null;
  source_ids: string[];
  unverified_citations: string[];
  unverified_numbers: string[];
  unverified_techniques: string[];
  injection_flags: string[];
  disclaimer: string;
}

export const digitalTwinAiApi = {
  status: (ws: string) => apiClient.get<DtAiStatus>(`${B}/ai/status`, w(ws)),
  ask: (ws: string, body: { twin_id: string; question: DtAiQuestion; params?: Record<string, any> }) =>
    apiClient.post<DtAiAnswer>(`${B}/ai/ask`, body, w(ws)),
};

// ---------------------------------------------------------------- 4. Digital Twin Reports (spec 33.13)
// (siorf/digital_twin/reporting.py)
/** The real 8 report kinds `TwinReportingService` implements - do not invent a 9th. */
export const DT_REPORT_KINDS = [
  'enterprise_posture', 'exposure_assessment', 'blast_radius', 'critical_asset_protection',
  'remediation_impact', 'security_control_coverage', 'historical_comparison', 'predictive_risk',
] as const;
export type DtReportKind = (typeof DT_REPORT_KINDS)[number];
/** What `export()` actually supports (siorf/digital_twin/reporting.py: `if fmt == ...`). */
export const DT_REPORT_FORMATS = ['json', 'csv', 'pdf'] as const;
export type DtReportFormat = (typeof DT_REPORT_FORMATS)[number];

export interface DtReportListItem {
  report_id: string;
  twin_id: string;
  kind: DtReportKind | string;
  title: string;
  data_sha256: string;
  created_by: string;
  created_at: number;
}

export interface DtReport extends DtReportListItem {
  integrity_ok: boolean;
  data: Record<string, any>;
}

export const digitalTwinReportsApi = {
  listReports: (ws: string, twinId?: string, params: Q = {}) =>
    apiClient.get<DtListResponse<DtReportListItem>>(`${B}/reports`, w(ws, { twin_id: twinId, ...params })),
  createReport: (ws: string, body: { twin_id: string; kind: DtReportKind; title: string; params?: Record<string, any> }) =>
    apiClient.post<DtReport>(`${B}/reports`, body, w(ws)),
  getReport: (ws: string, reportId: string) => apiClient.get<DtReport>(`${B}/reports/${reportId}`, w(ws)),
  /** Triggers a real file download via a blob response - mirrors
   * frontend/components/features/purple-ops/OperationsTabs.tsx's Reports panel
   * (`purpleOps.blob(...)` + `download(...)` from frontend/lib/api/purple-ops.ts), the existing
   * report-export download-trigger pattern in this app, rather than inventing new blob handling. */
  exportReportBlob: (ws: string, reportId: string, format: DtReportFormat) =>
    apiClient.get<Blob>(`${B}/reports/${reportId}/export`, { params: { workspace_id: ws, format }, responseType: 'blob' }),
};

/** Same download-trigger implementation as frontend/lib/api/purple-ops.ts's `download()` (creates an
 * object URL, clicks a throwaway anchor, revokes the URL) - kept local here rather than importing
 * from the Purple Team module to avoid a cross-feature dependency for one helper. */
export function downloadBlob(data: Blob | string, name: string, type = 'application/json') {
  const url = URL.createObjectURL(typeof data === 'string' ? new Blob([data], { type }) : data);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

/* ================================================================================================
 * Below this line: Enterprise Topology Explorer (33.2) / Digital Twin Asset Inspector (33.3) /
 * Identity Exposure Explorer (33.4). listAssets/listRelationships/listExposures/getQuality etc.
 * already exist above (added by another agent building the Command Center) - this section only
 * adds what was still missing for these three screens: business services, evidence links and the
 * exposure-analysis trigger. Per this file's convention: additive only, nothing above this line is
 * restructured.
 * ================================================================================================ */

// ---------------------------------------------------------------- Business services & dependencies
// (siorf/digital_twin/business.py). NOTE: list_business_services does NOT embed dependencies, and no
// GET route exists for a single service or for a service's dependency list (business.py's
// get_service()/list_dependencies() service methods are never wired into
// siorf/api/routers/digital_twin.py - only POST .../business-services/{id}/dependencies exists,
// which returns just the one just-created row). The only dependency data this API surface exposes
// for an arbitrary asset is the `business_context.depended_on_by` field embedded in a
// GET /critical-assets item (DtCriticalAsset.business_context above), and only for an asset that has
// actually been designated critical. There is no general "list dependencies touching asset X" route.
export interface DtBusinessService {
  service_id: string;
  twin_id: string;
  name: string;
  description: string | null;
  business_owner: string | null;
  technical_owner: string | null;
  criticality: string;
  data_sensitivity: string | null;
  availability_requirement: string | null;
  rto_minutes: number | null;
  rpo_minutes: number | null;
  regulatory_requirements: string[];
  created_by: string;
  created_at: number;
  updated_by: string | null;
  updated_at: number;
}

export interface DtDependency {
  dependency_id: string;
  twin_id: string;
  service_id: string;
  target_kind: string;
  target_id: string;
  dependency_classification: string;
  source: string;
  evidence_ref: string | null;
  created_by: string;
  created_at: number;
}

export const digitalTwinBusinessApi = {
  listBusinessServices: (ws: string, twinId: string, params?: { limit?: number; offset?: number }) =>
    apiClient.get<DtListResponse<DtBusinessService>>(`${B}/models/${twinId}/business-services`, w(ws, params)),
  /** POST .../business-services/{service_id}/dependencies (siorf.digital_twin.business.BusinessServiceModel.add_dependency).
   *  `evidence_backed` sources are rejected server-side unless evidence_ref is also given - not re-validated here,
   *  the backend's 422 is the real source of truth. */
  addDependency: (
    ws: string,
    twinId: string,
    serviceId: string,
    body: { target_kind: string; target_id: string; dependency_classification?: string; source?: string; evidence_ref?: string },
  ) => apiClient.post<DtDependency>(`${B}/models/${twinId}/business-services/${serviceId}/dependencies`, body, w(ws)),
};

// ---------------------------------------------------------------- Evidence links (siorf/digital_twin/evidence_link.py)
// Evidence is linked to a TWIN ARTIFACT (snapshot/exposure/risk_assessment/simulation_result/
// blast_radius_assessment), never directly to an ic_assets row - 'asset' is not a valid
// artifact_kind here. To show "evidence for this asset" anywhere, cross-reference via an artifact
// that itself names the asset (e.g. an exposure whose affected_entity_id is this asset).
export const DT_EVIDENCE_ARTIFACT_KINDS = ['snapshot', 'exposure', 'risk_assessment', 'simulation_result', 'blast_radius_assessment'] as const;
export type DtEvidenceArtifactKind = (typeof DT_EVIDENCE_ARTIFACT_KINDS)[number];

export interface DtEvidenceLink {
  link_id: string;
  twin_id: string;
  artifact_kind: DtEvidenceArtifactKind | string;
  artifact_id: string;
  evidence_ref: string;
  is_analytical_output: boolean;
  label: string | null;
  created_by: string;
  created_at: number;
}

export const digitalTwinEvidenceApi = {
  listEvidenceLinks: (ws: string, twinId: string, artifactKind?: DtEvidenceArtifactKind) =>
    apiClient
      .get<{ items: DtEvidenceLink[] }>(`${B}/models/${twinId}/evidence-links`, w(ws, { artifact_kind: artifactKind }))
      .then((r) => asArray<DtEvidenceLink>(r)),
  /** POST /evidence-links (generic - one route for every artifact kind, not one per kind).
   *  is_analytical_output must match the artifact's real nature or the backend rejects it (422) -
   *  see siorf.digital_twin.evidence_link.TwinEvidenceService.link's enforcement. */
  createEvidenceLink: (
    ws: string,
    twinId: string,
    body: { artifact_kind: DtEvidenceArtifactKind | string; artifact_id: string; evidence_ref: string; is_analytical_output: boolean; label?: string },
  ) => apiClient.post<DtEvidenceLink>(`${B}/evidence-links`, { twin_id: twinId, ...body }, w(ws)),
};

/** siorf/digital_twin/exposure.py analyze() result - never fabricates a count; `created` is a count
 *  per category just inserted, `control_table_available=false` means missing_control was honestly
 *  skipped (px_controls table unavailable in this deployment), not reported as zero findings. */
export interface DtExposureAnalyzeResult {
  twin_id: string;
  scope_asset_count: number;
  created: Record<string, number>;
  control_table_available: boolean;
  skipped_categories: Record<string, string>;
}

export const digitalTwinExposureAnalysisApi = {
  analyzeExposures: (ws: string, twinId: string) => apiClient.post<DtExposureAnalyzeResult>(`${B}/models/${twinId}/exposures/analyze`, {}, w(ws)),
};
