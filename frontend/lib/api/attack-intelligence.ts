import { apiClient } from './client';
import type { OOBListenerStatus } from './status';

/** siorf/attack_engine/oob_collaborator.py: observation rows as stored in the collaborator log. */
export interface OobObservation {
  type: 'observation';
  token: string;
  source: string;
  raw_event: Record<string, unknown>;
  observed_at: number;
  event_id: string;
}

export interface OobImportResult { scan_id: string; tokens_seen: number; observations: OobObservation[] }
export interface OobObservations { token: string; observations: OobObservation[]; count: number }

/** siorf/core/ml_feature_store.py MLFeatureStore.extract(). */
export interface MlFeatureRow {
  feature_id: string;
  scan_id: string;
  created_at: number;
  label: string;
  family: string;
  severity: string | null;
  confidence: number;
  status_code: number | null;
  body_length: number;
  headers_count: number;
  has_error: boolean;
  has_script: boolean;
  has_sql_error: boolean;
  waf_blocked: boolean;
  timing_delta: number | null;
  auth_context: string;
  baseline_available: boolean;
  baseline_status_changed: boolean;
  exploitdb_matches: number;
  known_exploited: boolean;
}

// ------------------------------------------------------------------ ATT&CK reference data (siorf/purpleops/attack/service.py). Needs purple:read.
export type AttackDomain = 'enterprise-attack' | 'mobile-attack' | 'ics-attack';
export interface AttackDataset {
  dataset_id: string; domain: string; version: string; source_url: string; source_modified: string | null; sha256: string; size_bytes: number;
  status: string; error: string | null; imported_by: string; fetched_at: number; activated_at: number | null;
  stats: { techniques?: number; subtechniques?: number; relationships?: number; [k: string]: unknown };
}
export interface AttackSyncLogRow { domain: string; requested_version: string | null; outcome: string; detail: string; actor: string; started_at: number; finished_at: number }
export interface AttackReference { source_name?: string; url?: string; description?: string }
export interface AttackObject {
  stix_id: string; type: string; id: string | null; name: string; url: string | null; revoked: boolean; deprecated: boolean;
  is_subtechnique: boolean; parent_id: string | null; tactics: string[]; platforms: string[];
  /** Only on full objects (tactics list, technique and entity detail). */
  description?: string | null; data?: Record<string, any>; created?: string | null; modified?: string | null;
}
export type AttackRelated = AttackObject & { relationship_description: string | null; references: AttackReference[] };
export interface AttackDetectionStrategy {
  id: string | null; name: string; url: string | null;
  analytics: { id: string | null; name: string; description: string | null; platforms: string[]; log_sources: { name: string | null; channel: string | null; data_component: string | null }[]; mutable_elements: { field?: string; description?: string }[] }[];
}
export interface AttackTechniqueDetail {
  domain: string; version: string; technique: AttackObject; subtechniques: AttackObject[]; mitigations: AttackRelated[]; groups: AttackRelated[];
  software: AttackRelated[]; campaigns: AttackRelated[]; detection_strategies: AttackDetectionStrategy[]; data_components: AttackRelated[]; revoked_by: string[];
}
export interface AttackPage<T> { domain: string; version: string; items: T[]; total: number; limit: number; offset: number }
export interface AttackDiff {
  domain: string; from: string; to: string;
  added: { id: string; name: string }[]; newly_revoked: { id: string; name: string }[]; newly_deprecated: { id: string; name: string }[]; removed: { id: string; name: string }[];
  renamed: { id: string; from: string; to: string }[]; tactics_changed: { id: string; from: string[]; to: string[] }[];
}

type Q = Record<string, string | number | boolean | undefined>;
const B = '/attack-intelligence';

export const attackReferenceApi = {
  datasets: (domain?: AttackDomain) => apiClient.get<{ items: AttackDataset[]; recent_syncs: AttackSyncLogRow[]; domains: string[] }>(`${B}/datasets`, { params: { domain } }),
  /** Needs purple:admin and a platform administrator. Downloads from the configured ATT&CK source. */
  sync: (domain: AttackDomain, version?: string) => apiClient.post<{ outcome: string; dataset: AttackDataset; previous_version?: string | null }>(`${B}/sync`, { domain, version }, { timeout: 600_000 }),
  tactics: (domain: AttackDomain, version?: string) => apiClient.get<{ domain: string; version: string; items: (AttackObject & { shortname: string; technique_count: number })[] }>(`${B}/tactics`, { params: { domain, version } }),
  techniques: (domain: AttackDomain, p: Q) => apiClient.get<AttackPage<AttackObject>>(`${B}/techniques`, { params: { domain, ...p } }),
  technique: (id: string, domain: AttackDomain, version?: string) => apiClient.get<AttackTechniqueDetail>(`${B}/techniques/${encodeURIComponent(id)}`, { params: { domain, version } }),
  groups: (domain: AttackDomain, p: Q) => apiClient.get<AttackPage<AttackObject & { aliases: string[] }>>(`${B}/groups`, { params: { domain, ...p } }),
  campaigns: (domain: AttackDomain, p: Q) => apiClient.get<AttackPage<AttackObject & { aliases: string[] }>>(`${B}/campaigns`, { params: { domain, ...p } }),
  entity: (externalId: string, domain: AttackDomain, version?: string) => apiClient.get<{ domain: string; version: string; object: AttackObject; techniques: AttackRelated[] }>(`${B}/entities/${encodeURIComponent(externalId)}`, { params: { domain, version } }),
  diff: (domain: AttackDomain, from_version: string, to_version: string) => apiClient.get<AttackDiff>(`${B}/diff`, { params: { domain, from_version, to_version } }),
};

export const attackIntelligenceApi = {
  /** Needs scans:read. Reports whether each live listener is actually bound, not just configured. */
  oobStatus: () => apiClient.get<OOBListenerStatus>(`${B}/oob/status`),
  /** Needs scans:update. Only tokens of canaries created for `scan_id` are matched against the text. */
  importOobLog: (body: { scan_id: string; log_text: string; source?: string }) => apiClient.post<OobImportResult>(`${B}/oob/import-log`, body),
  oobObservations: (token: string) => apiClient.get<OobObservations>(`${B}/oob/${encodeURIComponent(token)}/observations`),
  mlFeatures: (limit = 200) => apiClient.get<{ items: MlFeatureRow[]; total: number; limit: number }>(`${B}/ml/features`, { params: { limit } }),
};
