/** Phase 6 API (/api/v1/purple-team). Rows are passed through as the server returns them; the screens never compute security results of their own. */
import { apiClient } from '@/lib/api/client';

export type Row = Record<string, any>;
export type Query = Record<string, string | number | boolean | undefined>;

const clean = (q: Query) => Object.fromEntries(Object.entries(q).filter(([, v]) => v !== undefined && v !== ''));

export const PURPLE_PERMISSIONS = { read: 'purple:read', write: 'purple:write', admin: 'purple:admin' } as const;

export const purpleOps = {
  get: <T = Row>(ws: string, path: string, q: Query = {}) => apiClient.get<T>(`/purple-team/${path}`, { params: clean({ workspace_id: ws, ...q }) }),
  post: <T = Row>(ws: string, path: string, body: unknown = {}, q: Query = {}) => apiClient.post<T>(`/purple-team/${path}`, body, { params: clean({ workspace_id: ws, ...q }) }),
  patch: <T = Row>(ws: string, path: string, body: unknown) => apiClient.patch<T>(`/purple-team/${path}`, body, { params: { workspace_id: ws } }),
  remove: <T = Row>(ws: string, path: string) => apiClient.delete<T>(`/purple-team/${path}`, { params: { workspace_id: ws } }),
  blob: (ws: string, path: string, q: Query = {}) => apiClient.get<Blob>(`/purple-team/${path}`, { params: clean({ workspace_id: ws, ...q }), responseType: 'blob' }),
  attack: <T = Row>(path: string, q: Query = {}) => apiClient.get<T>(`/attack-intelligence/${path}`, { params: clean(q) }),
  attackSync: (domain: string) => apiClient.post<Row>('/attack-intelligence/sync', { domain }, { timeout: 600_000 }),
  assets: (ws: string) => apiClient.get<{ items: Row[] }>('/intelligence/assets', { params: { workspace_id: ws, limit: 500 } }),
  analyses: (ws: string) => apiClient.get<{ items: Row[] }>('/reasoning/analyses', { params: { workspace_id: ws, limit: 100 } }),
};

// ====================================================================== ATT&CK group emulation (siorf/purple_team/group_scenarios.py)
// Pick a documented threat actor and generate a runnable scenario from its real
// ATT&CK techniques. The generated scenario still runs only against authorized
// targets through the same per-phase gates as any other scenario.
export interface AttackGroupSummary {
  group_id: string;
  name: string;
  aliases: string[];
  technique_count: number;
  auto_executable: number;
  manual_only: number;
  tactics_covered: string[];
}

export const attackGroups = {
  list: (ws: string) => purpleOps.get<{ items: AttackGroupSummary[]; total: number }>(ws, 'groups'),
  generateScenario: (ws: string, groupId: string) =>
    purpleOps.post<{ status: string; scenario: Row; generated_from: Row }>(ws, `groups/${encodeURIComponent(groupId)}/scenario`),
};

// ====================================================================== graph overlay (siorf/purpleops/graph_overlay.py)
// Read-only defensive-coverage overlay on the existing Phase 2/3 attack-path graph. A path is NEVER reported as
// impossible just because a detection rule or control exists, and `validated_coverage` only means "every step has
// recent evidence of detection or prevention" — not that the org is safe or the path is blocked. Keep that framing
// in any UI copy built on these types.
export type PxCoverageClass = 'detection_gap' | 'insufficient_telemetry' | 'unknown_coverage' | 'requires_assessment' | 'validated_coverage';

export interface PxControlRef { control_id: string; name: string; category: string; health_status: string; integration_status: string }
export interface PxTelemetryCategory { category: string; events: number; latest: number | null }
export interface PxValidationRef { validation_id: string; scenario_key: string; technique_ids: string[]; telemetry_status: string; detection_status: string; prevention_status: string; response_status: string; ended_at: number | null; evidence_artifact_id: string | null }
export interface PxOpenGap { gap_id: string; category: string; technique_id: string; severity: string; status: string }

export interface PxGraphAsset {
  asset_id: string;
  controls: PxControlRef[];
  telemetry_last_30_days: PxTelemetryCategory[];
  validations: PxValidationRef[];
  open_gaps: PxOpenGap[];
}

export interface PxGraphAnalysisItem { path_id: string; entry: string; goal: string; score: number; classification: PxCoverageClass }
export interface PxGraphAnalysis {
  analysis_id: string;
  total_paths: number;
  classified: number;
  items: PxGraphAnalysisItem[];
  counts: Record<PxCoverageClass, number>;
}

export interface PxGraphStepTechnique { technique_id: string; status: string }
export interface PxGraphStep {
  index: number;
  label: string;
  asset_id: string | null;
  techniques: PxGraphStepTechnique[];
  classification: PxCoverageClass;
  controls: PxControlRef[];
  open_gaps: PxOpenGap[];
  telemetry: PxTelemetryCategory[];
  validations: string[];
}
export interface PxGraphPath {
  analysis_id: string;
  path_id: string;
  classification: PxCoverageClass;
  steps: PxGraphStep[];
  note: string;
}

export const purpleGraph = {
  getGraphAsset: (ws: string, assetId: string) => purpleOps.get<PxGraphAsset>(ws, `graph/assets/${assetId}`),
  getGraphAnalysis: (ws: string, analysisId: string, limit?: number) => purpleOps.get<PxGraphAnalysis>(ws, `graph/analyses/${analysisId}`, { limit }),
  getGraphPath: (ws: string, analysisId: string, pathId: string) => purpleOps.get<PxGraphPath>(ws, `graph/analyses/${analysisId}/paths/${pathId}`),
};

export function download(data: Blob | string, name: string, type = 'application/json') {
  const url = URL.createObjectURL(typeof data === 'string' ? new Blob([data], { type }) : data);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}
