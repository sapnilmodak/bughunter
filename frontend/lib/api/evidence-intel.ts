import { apiClient } from './client';

type Q = Record<string, string | number | boolean | undefined>;
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }
/** siorf/evidence_intel ei_keys: the registry used to verify manifest and checkpoint signatures. */
export interface SigningKey { key_id: string; status: string; added_at: number; retired_at: number | null; note: string | null }
export const EVIDENCE_PERMISSIONS = { read: 'evidence:read', write: 'evidence:write', export: 'evidence:export', admin: 'evidence:admin' } as const;

export type IntegrityStatus = 'VERIFIED' | 'TAMPER_DETECTED' | 'MISSING' | 'SIGNATURE_INVALID' | 'CUSTODY_CHAIN_BROKEN' | 'STORAGE_POLICY_UNVERIFIED' | 'VERIFICATION_FAILED' | 'ANCHOR_UNVERIFIED';
export type ElementState = 'OBSERVED' | 'VALIDATED' | 'INFERRED' | 'HYPOTHETICAL' | 'DISPROVEN' | 'INCONCLUSIVE';

export interface ArtifactRow {
  artifact_id: string; name: string; kind: string; campaign_id: string | null; created_at: number; status: string; retain_until: number | null; latest_version: number | null; sha256: string | null;
  size_bytes: number | null; media_type: string | null; integrity_status: string; retention_state: string; legal_hold: boolean;
}
export interface Check { ok: boolean | null; [k: string]: any }
export interface Verification { verification_id: string; artifact_id: string; status: IntegrityStatus; checks: Record<string, Check>; verified_at?: number; created_at?: number; correlation_id?: string; verified_by?: string }
export interface CustodyEvent { seq: number; event_id: string; artifact_id: string | null; version: number | null; action: string; actor: string; occurred_at: number; correlation_id: string; sha256: string | null; prev_hash: string | null; entry_hash: string; detail: Record<string, any> }
export interface ArtifactDetail {
  artifact_id: string; name: string; kind: string; campaign_id: string | null; created_by: string; created_at: number;
  versions: { version: number; sha256: string; size_bytes: number; media_type: string; storage_backend: string; lock_mode: string | null; created_by: string; created_at: number }[];
  state: { status: string; retain_until: number | null; deleted_at: number | null };
  links: { entity_kind: string; entity_id: string }[]; legal_holds: { hold_id: string; reason: string; placed_by: string; placed_at: number }[];
  last_verification: { verification_id: string; status: IntegrityStatus; created_at: number } | null; manifests: { version: number; at_ingestion: number; key_id: string; created_at: number }[];
  validation_results: { result_id: string; module_id: string; module_version: string; status: string; verification_level: string; confidence: string; finding_id: string | null; asset_id: string; ended_at: number }[];
  graph_links: { analysis_id: string; path_id: string; element_kind: string; element_id: string; state: ElementState }[]; derived_from: string[];
  storage: { backend: string; immutability_enforced: boolean; object: { present: boolean; mode?: string | null; retain_until?: number | null; legal_hold?: string | null; version_id?: string | null; error?: string } | null };
}
export interface Manifest { manifest: Record<string, any>; body_sha256: string; signature: string; key_id: string; signature_valid: boolean; signature_note: string; created_at: number; at_ingestion: boolean }
export interface Checkpoint { checkpoint_id: string; checkpoint_seq: number; created_at: number; key_id: string; anchor_status: string; anchor_ref: string | null; body_sha256: string; created_by: string; heads: Record<string, any> }
export interface CheckpointVerify { status: string; checkpoints: number; anchored_checkpoints?: number; problems: { checkpoint_seq?: number; code: string; detail: any }[]; anchor: Record<string, any>; limitation?: string; latest?: Checkpoint }
export interface Overview {
  artifacts: { active: number; deleted: number; bytes: number; by_kind: Record<string, number> }; integrity: { live_artifacts: number; ever_verified: number; never_verified: number; latest_by_status: Record<string, number>; failed: number };
  verified: number; failed_integrity: number; pending_verification: number; legal_holds_active: number; evidence_coverage: { findings: number; findings_with_evidence: number; artifacts_linked_to_findings: number };
  replay: { campaigns: number; campaigns_with_events: number }; exports: Record<string, number>; checkpoints: { count: number; last_at: number | null; anchor: Record<string, any> }; storage: Record<string, any>; sources: string;
}
export interface ExportJob {
  export_id: string; campaign_id: string | null; artifact_ids: string[] | null; include_content: boolean; status: string; requested_by: string; size_bytes: number | null; file_sha256: string | null; manifest_id: string | null; error: string | null;
  attempts: number; verification: { ok?: boolean; offline_verification?: Record<string, boolean>; integrity_by_status?: Record<string, number>; artifacts?: number; manifest_only?: boolean } | null; created_at: number; started_at: number | null; completed_at: number | null; expires_at: number;
}
export interface Policy { policy_id: string; name: string; retain_days: number; description: string | null; created_by: string; created_at: number }
export interface RetentionReport { active: number; deleted: number; retained: number; past_retention: number; on_hold: number; expiring_30d: number; no_retention: number; open_holds: number; storage: Record<string, any> }

export interface PathStep {
  index: number; label: string; kind: string; from: { state: string[]; name: string }; to: { state: string[]; name: string }; state: ElementState; phase3_state: ElementState; evidence_verification: string | null; confidence: string | null;
  links: { link_id: string; state: ElementState; result_id: string | null; artifact_id: string | null; finding_id: string | null; confidence: string | null; methodology: string | null; module_ref: string | null; observed_at: number | null; linked_by: string }[];
  evidence: { results: any[]; artifacts: any[]; findings: any[] }; missing_evidence: string[]; unverified_assumptions: any[];
}
export interface Impact { level: string; reason?: string; kind?: string; inputs: Record<string, any>; evidence_strength?: Record<string, number>; formula: string; calculation?: string[]; missing_inputs: string[]; asset?: string }
export interface PathEvidence {
  analysis_id: string; path_id: string; entry: Record<string, any>; objective: string | null; steps: PathStep[]; summary: { by_state: Record<string, number>; total_steps: number; steps_with_validation: number; has_disproven_step: boolean };
  chain_proven: boolean; note: string; missing_evidence: { step: number; gap: string }[]; business_impact: Impact;
}
export interface ElementEvidence { element_kind: string; element_id: string; state: ElementState; links: any[]; evidence: { results: any[]; artifacts: any[]; findings: any[] }; missing_evidence: string[] }

export interface JournalEvent { position: number; source: 'campaign' | 'validation' | 'operations'; seq: number; event_id: string; type: string; actor: string; at: number; result: string | null; resource: string | null; correlation_id: string; entry_hash: string; payload: Record<string, any> }
export interface Replay { replay_id: string; campaign_id: string; created_by: string; created_at: number; filters: Record<string, string>; position: number; total_events: number; integrity: Record<string, { ok: boolean; reason?: string | null; first_bad_seq?: number | null; checked?: number; present?: boolean }>; re_executed_nothing: boolean; current_event?: { position: number; type: string; source: string; at: number; event_id: string } | null }
export interface Timeline { replay_id: string; filters: Record<string, string>; total: number; limit: number; offset: number; position: number; trusted: boolean; note: string; items: JournalEvent[] }
export interface ReplayState { campaign_id: string; position: number; total_events: number; as_of: number | null; state: Record<string, any>; state_digest: string; deterministic: boolean; snapshot_used: string | null; snapshot_problem: string | null; trusted: boolean; integrity: Replay['integrity'] }
export interface Compare { identical: boolean; differences: { path: string; change: string; from?: any; to?: any }[]; events_between: { position: number; source: string; type: string; actor: string }[]; a: { position: number; digest: string }; b: { position: number; digest: string } }
export interface Snapshot { snapshot_id: string; position: number; digest: string; schema_version: number; created_by: string; created_at: number }

export const evidenceApi = {
  overview: (ws: string) => apiClient.get<Overview>('/evidence/overview', w(ws)),
  integritySummary: (ws: string) => apiClient.get<Overview['integrity'] & { checkpoints: CheckpointVerify }>('/evidence/integrity/summary', w(ws)),
  custodySummary: (ws: string) => apiClient.get<{ chain: { ok: boolean; checked: number; first_bad_seq: number | null; reason: string | null }; by_action: Record<string, number>; recent: CustodyEvent[]; checkpoints: string }>('/evidence/custody/summary', w(ws)),
  artifacts: (ws: string, p?: Q) => apiClient.get<Page<ArtifactRow>>('/evidence/artifacts', w(ws, p)),
  artifact: (ws: string, id: string) => apiClient.get<ArtifactDetail>(`/evidence/artifacts/${id}`, w(ws)),
  manifest: (ws: string, id: string) => apiClient.get<Manifest>(`/evidence/artifacts/${id}/manifest`, w(ws)),
  verify: (ws: string, id: string) => apiClient.post<Verification>(`/evidence/artifacts/${id}/verify`, {}, w(ws)),
  integrity: (ws: string, id: string) => apiClient.get<{ items: Verification[] }>(`/evidence/artifacts/${id}/integrity`, w(ws)),
  custody: (ws: string, id: string) => apiClient.get<{ integrity: { ok: boolean; reason: string | null }; events: CustodyEvent[] }>(`/evidence/artifacts/${id}/custody`, w(ws)),
  verifyAll: (ws: string) => apiClient.post<{ checked: number; by_status: Record<string, number>; not_verified: { artifact_id: string; status: string }[]; checkpoint_status: string; custody_chain_ok: boolean }>('/evidence/integrity/verify-all', {}, w(ws)),
  // Without this header the client's JSON default makes axios serialise the FormData as JSON and the file never arrives.
  upload: (ws: string, form: FormData) => apiClient.post<ArtifactDetail>('/evidence/artifacts', form, { ...w(ws), headers: { 'Content-Type': 'multipart/form-data' }, timeout: 120000 }),
  hold: (ws: string, id: string, reason: string) => apiClient.post<any>(`/evidence/artifacts/${id}/legal-hold`, { reason }, w(ws)),
  releaseHold: (ws: string, id: string, reason: string, holdId?: string) => apiClient.post<any>(`/evidence/artifacts/${id}/release-hold`, { reason }, w(ws, holdId ? { hold_id: holdId } : undefined)),
  policies: (ws: string) => apiClient.get<{ items: Policy[]; report: RetentionReport }>('/evidence/retention/policies', w(ws)),
  createPolicy: (ws: string, body: { name: string; retain_days: number; description?: string }) => apiClient.post<Policy>('/evidence/retention/policies', body, w(ws)),
  applyPolicy: (ws: string, id: string, policy_id: string) => apiClient.post<any>(`/evidence/artifacts/${id}/retention-policy`, { policy_id }, w(ws)),
  checkpoints: (ws: string) => apiClient.get<Page<Checkpoint> & { anchor: Record<string, any> }>('/evidence/checkpoints', w(ws)),
  createCheckpoint: (ws: string, force = false) => apiClient.post<{ created: boolean; reason?: string; checkpoint: Checkpoint }>('/evidence/checkpoints', {}, w(ws, { force })),
  keys: (ws: string) => apiClient.get<{ items: SigningKey[] }>('/evidence/keys', w(ws)),
  exportJob: (ws: string, id: string) => apiClient.get<ExportJob>(`/evidence/exports/${id}`, w(ws)),
  verifyCheckpoints: (ws: string) => apiClient.get<CheckpointVerify>('/evidence/checkpoints/verify', w(ws)),
  reconcile: (ws: string) => apiClient.post<any>('/evidence/reconcile', {}, w(ws)),
  exports: (ws: string, p?: Q) => apiClient.get<Page<ExportJob>>('/evidence/exports', w(ws, p)),
  createExport: (ws: string, body: { campaign_id?: string; artifact_ids?: string[]; include_content: boolean; ttl_seconds: number }) => apiClient.post<ExportJob>('/evidence/exports', body, w(ws)),
  downloadExport: (ws: string, id: string) => apiClient.get<Blob>(`/evidence/exports/${id}/download`, { ...w(ws), responseType: 'blob' }),

  pathEvidence: (ws: string, pathId: string, analysisId?: string) => apiClient.get<PathEvidence>(`/attack-graph/paths/${encodeURIComponent(pathId)}/evidence`, w(ws, { analysis_id: analysisId })),
  assetImpact: (ws: string, assetId: string) => apiClient.get<Impact>(`/attack-graph/assets/${encodeURIComponent(assetId)}/impact`, w(ws)),
  nodeEvidence: (ws: string, id: string, analysisId?: string) => apiClient.get<ElementEvidence>(`/attack-graph/nodes/${encodeURIComponent(id)}/evidence`, w(ws, { analysis_id: analysisId })),
  edgeEvidence: (ws: string, id: string, analysisId?: string) => apiClient.get<ElementEvidence>(`/attack-graph/edges/${encodeURIComponent(id.replace('#', '~'))}/evidence`, w(ws, { analysis_id: analysisId })),
  linkResult: (ws: string, pathId: string, body: { analysis_id: string; element_kind: 'node' | 'edge' | 'path'; element_id?: string; result_id: string; step_index?: number; note?: string }) =>
    apiClient.post<any>(`/attack-graph/paths/${encodeURIComponent(pathId)}/evidence/links`, body, w(ws)),
  syncPath: (ws: string, pathId: string, analysisId: string) => apiClient.post<{ linked: number; already_linked: number }>(`/attack-graph/paths/${encodeURIComponent(pathId)}/evidence/sync`, {}, w(ws, { analysis_id: analysisId })),

  events: (ws: string, cid: string, p?: Q) => apiClient.get<Page<any> & { trusted: boolean }>(`/redteam/campaigns/${cid}/events`, w(ws, p)),
  startReplay: (ws: string, cid: string, filters: Record<string, string> = {}, from_checkpoint?: string) => apiClient.post<Replay>(`/redteam/campaigns/${cid}/replay`, { filters, from_checkpoint }, w(ws)),
  replay: (ws: string, id: string) => apiClient.get<Replay>(`/redteam/replays/${id}`, w(ws)),
  timeline: (ws: string, id: string, p?: Q) => apiClient.get<Timeline>(`/redteam/replays/${id}/timeline`, w(ws, p)),
  replayState: (ws: string, id: string, position?: number) => apiClient.get<ReplayState>(`/redteam/replays/${id}/state`, w(ws, { position })),
  move: (ws: string, id: string, body: { step?: number; position?: number; timestamp?: number; event_id?: string; checkpoint?: string }) => apiClient.post<Replay>(`/redteam/replays/${id}/move`, body, w(ws)),
  compare: (ws: string, id: string, a: number, b: number) => apiClient.post<Compare>(`/redteam/replays/${id}/compare`, { position_a: a, position_b: b }, w(ws)),
  snapshots: (ws: string, cid: string) => apiClient.get<{ items: Snapshot[] }>(`/redteam/campaigns/${cid}/snapshots`, w(ws)),
  createSnapshot: (ws: string, cid: string, position?: number) => apiClient.post<Snapshot>(`/redteam/campaigns/${cid}/snapshots`, { position }, w(ws)),
  consistency: (ws: string, cid: string) => apiClient.get<{ ok: boolean; problems: string[]; events: number; integrity: Replay['integrity'] }>(`/redteam/campaigns/${cid}/consistency`, w(ws)),
};
