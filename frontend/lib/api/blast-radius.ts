import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';
import type { RsAnalysis, RsPathSummary } from './reasoning';

/** Mirrors siorf/blast_radius behavior kinds. */
export type BzBehaviorKind =
  | 'crash_dos'
  | 'credential_access_attempt'
  | 'persistence_write'
  | 'privilege_escalation_attempt'
  | 'network_connect'
  | 'process_exec'
  | 'file_write_sensitive'
  | string;

export type BzSeverity = 'low' | 'medium' | 'high' | 'critical' | string;

export interface BzBehavior {
  behavior_id: string;
  source: string;
  kind: BzBehaviorKind;
  mitre_technique: string;
  severity: BzSeverity;
  /** The backend stores this as JSON and returns it parsed (siorf.blast_radius.service: jl(b["detail"])) -
   *  it is a structured object, not a plain string. Render it defensively. */
  detail: Record<string, any> | string;
  created_at: number;
}

export interface BzCorrelation {
  correlation_id: string;
  workspace_id: string;
  binary_analysis_id: string;
  asset_id: string;
  entry_type: string;
  analysis_id: string | null;
  status: string;
  /** Free-form summary blob; shape is not guaranteed, so callers must read it defensively. */
  summary: Record<string, any> | null;
  created_by: string;
  created_at: number;
}

export interface BzCorrelationDetail {
  correlation: BzCorrelation;
  behaviors: BzBehavior[];
  /** Null when the correlation's status is "no_behaviors" (nothing to reason over). */
  analysis: RsAnalysis | null;
  /** The router (siorf/api/routers/blast_radius.py) returns this as `null` (no analysis_id) or exactly
   *  whatever `ReasoningService.list_paths` returns - {total, items} - never a bare array. Normalize with
   *  `asArray()` before use; do not read `.length`/`.map` on this field directly. */
  paths: { total: number; items: RsPathSummary[] } | null;
}

type Q = Record<string, string | number | boolean | undefined>;
const B = '/blast-radius';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export const BLAST_RADIUS_PERMISSIONS = { read: 'blast_radius:read', analyze: 'blast_radius:analyze' } as const;

export const blastRadiusApi = {
  correlate: (ws: string, binaryAnalysisId: string, assetId: string) =>
    apiClient.post<BzCorrelation>(`${B}/correlate`, { binary_analysis_id: binaryAnalysisId, asset_id: assetId }, w(ws)),
  getCorrelation: (ws: string, correlationId: string) =>
    apiClient.get<BzCorrelationDetail>(`${B}/${correlationId}`, w(ws)),
  listCorrelations: (ws: string) =>
    apiClient.get<BzCorrelation[]>(`${B}/`, w(ws)).then((res) => asArray<BzCorrelation>(res)),
};
