import { apiClient } from './client';
import { tenantParams } from './tenant';

export interface AuditEntry {
  id: number;
  actor: string;
  action: string;
  detail: Record<string, any>;
  created_at: number;
  // Hash-chain fields - null for entries written before the hash-chain
  // migration was applied ("legacy" entries, not tampered).
  entry_hash: string | null;
  previous_hash: string | null;
}

export interface AuditListResponse {
  items: AuditEntry[];
  total: number;
}

export interface AuditChainVerification {
  valid: boolean;
  entries_verified: number;
  legacy_unverified_count: number;
  first_broken_at: number | null;
  broken_entry_id: number | null;
  total_entries: number;
}

export interface AuditAnomaly {
  anomaly_id: string;
  anomaly_type: 'off_hours_burst' | 'rapid_scope_escalation' | 'chain_integrity_violation' | string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  actor: string | null;
  entries_involved: number[];
  description: string;
  detected_at: number;
  acknowledged: boolean;
}

export interface AuditAnomalyListResponse {
  items: AuditAnomaly[];
  count: number;
}

export interface EvidencePackScanRef {
  scan_type: string;
  baseline_scan_id: string;
  current_scan_id: string;
}

export const auditsApi = {
  /**
   * List audit logs
   */
  async list(params?: {
    limit?: number;
    offset?: number;
    actor?: string;
    action?: string;
  }): Promise<AuditListResponse> {
    return apiClient.get<AuditListResponse>('/audits', { params });
  },

  /**
   * Get audit entry by ID
   */
  async get(auditId: number): Promise<AuditEntry> {
    return apiClient.get<AuditEntry>(`/audits/${auditId}`);
  },

  /**
   * Verify the tamper-evident hash chain over every audit entry.
   */
  async verifyChain(): Promise<AuditChainVerification> {
    return apiClient.get<AuditChainVerification>('/audits/verify');
  },

  /**
   * List anomalies found by the periodic audit-log anomaly detector.
   */
  async listAnomalies(params?: {
    acknowledged?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<AuditAnomalyListResponse> {
    return apiClient.get<AuditAnomalyListResponse>('/audits/anomalies', { params });
  },

  /**
   * Mark an audit anomaly as acknowledged/reviewed.
   */
  async acknowledgeAnomaly(anomalyId: string): Promise<{ status: string; anomaly_id: string }> {
    return apiClient.post(`/audits/anomalies/${anomalyId}/acknowledge`, {});
  },

  /**
   * Generate and download a compliance evidence pack PDF.
   */
  async downloadEvidencePack(params: {
    target: string;
    actor?: string;
    limit?: number;
    scan_diffs?: EvidencePackScanRef[];
  }): Promise<Blob> {
    const response = await apiClient.getInstance().post(
      '/audits/evidence-pack',
      {
        target: params.target,
        actor: params.actor,
        limit: params.limit ?? 500,
        scan_diffs: params.scan_diffs ?? [],
      },
      // The workspace is only checked when scan_diffs are included.
      { responseType: 'blob', params: tenantParams() }
    );
    return response.data;
  },
};

