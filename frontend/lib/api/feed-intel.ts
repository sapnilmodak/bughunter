import { apiClient } from './client';
import { VersionMatch } from '@/types';
import { asArray } from '@/lib/utils/asArray';

export interface FeedIntelStatus {
  enabled: boolean;
  auto_sync: boolean;
  normalized_path: string;
  manifest_path: string;
  record_count: number;
  generated_at?: string | null;
  sources: Record<string, unknown>;
}

/** POST /feed-intel/sync. `reason` is only present when no new snapshot was written. */
export interface FeedIntelSyncResult {
  enabled: boolean;
  records: number;
  reason?: string;
  sources: { source: string; records: number; error?: string }[];
  started_at?: number;
  finished_at?: number;
  normalized_path?: string;
}

export function feedSyncMessage(r: FeedIntelSyncResult): string {
  const errors = (r.sources ?? []).filter((s) => s.error).map((s) => `${s.source}: ${s.error}`);
  if (r.reason) return `Feed sync failed: ${r.reason}${errors.length ? ` (${errors.join('; ')})` : ''}`;
  return `Feed sync: completed (${r.records ?? 0} records)`;
}

export interface ReevalRun {
  run_id: string;
  trigger_source: string;
  started_at: number;
  finished_at: number | null;
  findings_scanned: number;
  findings_updated: number;
  error: string | null;
}

export interface AdvisorySummary {
  id: string;
  sources: string[];
  kev: boolean;
  title?: string;
  vendor_project?: string;
  product?: string;
  severity?: string;
}

export const feedIntelApi = {
  publicReferences: (cve: string) => apiClient.get<{
    items: { edb_id: string; title: string; published_date: string | null; platform: string | null }[];
    has_more: boolean;
  }>(`/intelligence/advisories/${encodeURIComponent(cve)}/public-references`),
  observations: (cve: string, workspace: string) => apiClient.get<{
    items: { finding_id: string; title: string; display_name: string; severity: string; verification_status: string }[];
    has_more: boolean;
  }>(`/intelligence/advisories/${encodeURIComponent(cve)}/observations`, {
    params: { workspace_id: workspace },
  }),
  advisories: (offset: number, kevOnly: boolean) =>
    apiClient.get<{ items: AdvisorySummary[]; total: number; snapshot_at: number | null }>(
      '/feed-intel/advisories', { params: { limit: 10, offset, kev_only: kevOnly } },
    ),
  status: () => apiClient.get<FeedIntelStatus>('/feed-intel/status'),
  /** Look up CVE/GHSA/advisory IDs in the local normalized feed store. Unknown IDs are simply absent from records. */
  lookup: (ids: string[]) => apiClient.post<{ records: Array<Record<string, unknown>> }>('/feed-intel/lookup', { ids }),
  sync: (maxRecords: number = 50000) =>
    apiClient.post<FeedIntelSyncResult & { reeval_triggered: boolean }>('/feed-intel/sync', {
      max_records: maxRecords,
    }),
  reevalRuns: (limit: number = 50) => apiClient.get<ReevalRun[]>('/feed-intel/reeval-runs', { params: { limit } }).then((res) => asArray<ReevalRun>(res)),
  versionMatch: (product: string, version: string, cveIds: string[]) =>
    apiClient.post<{ matches: VersionMatch[] }>('/feed-intel/version-match', {
      product,
      version,
      cve_ids: cveIds,
    }),
};
