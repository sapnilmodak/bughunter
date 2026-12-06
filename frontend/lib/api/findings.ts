import { apiClient } from './client';
import {
  Finding,
  FindingDetail,
  FindingFilters,
  PaginationParams,
  FindingStatus,
  FindingProof,
  FindingReplayBundle,
} from '@/types';
import { asArray } from '@/lib/utils/asArray';
import { toFindingPage, type FindingPage } from '@/lib/findings/workflow';

export interface SavedFindingFilter {
  filter_id: string;
  name: string;
  description?: string | null;
  filters: Record<string, unknown>;
  created_at: number;
  updated_at: number;
}

/** Row shape of /findings/search, /findings/status/{s} and /findings/assigned (no scan_id/index fields). */
export interface FindingRow {
  finding_id: string;
  vulnerability: string;
  endpoint?: string;
  parameter?: string | null;
  severity: string;
  method?: string;
  status?: string;
  owner?: string | null;
  due_date?: number | null;
  assigned_at?: number | null;
  relevance_score?: number;
  matched_fields?: string[];
}

export interface FindingLink {
  link_id: string;
  finding_id: string;
  scan_id: string;
  finding_index: number;
  vulnerability: string;
  severity: string;
  endpoint?: string;
  created_at: number;
}

export interface FindingVerification {
  finding_id: string;
  verified: boolean;
  verification_notes?: string | null;
  verified_by?: string | null;
  verified_at?: number | null;
}

export interface FindingStatusRecord {
  finding_id: string;
  current_status: string;
  status_updated_at?: number | null;
  status_updated_by?: string | null;
  history: { status: string; comment?: string | null; changed_by?: string | null; changed_at: number }[];
}

export interface FindingRemediation {
  remediation_id: string;
  description?: string | null;
  steps: string[];
  created_by?: string | null;
  created_at: number;
  updated_at?: number | null;
}

export interface FindingComment {
  comment_id: string;
  finding_id: string;
  user_id: string;
  username?: string | null;
  content: string;
  parent_comment_id?: string | null;
  mentions: string[];
  created_at: number;
  updated_at: number;
  replies?: FindingComment[];
}

export interface FindingStatusUpdate {
  status: FindingStatus;
  owner?: string;
  due_date?: number | null;
  sla_policy?: string;
  risk_acceptance_reason?: string;
  false_positive_reason?: string;
  resolution_summary?: string;
  tags?: string[];
  comment?: string;
  revocation_checklist?: string[];
}

export interface FindingLifecycleSummary {
  total: number;
  by_status: Record<string, number>;
  by_owner: Record<string, number>;
  by_sla_policy: Record<string, number>;
  overdue: number;
  due_next_7_days: number;
  accepted_risk: number;
  retest_needed: number;
  generated_at: number;
}

export interface FindingRetestRequest {
  reason?: string;
  profile?: string;
  start_scan?: boolean;
  campaign_id?: string;
}

export interface FindingRetestResponse {
  status: string;
  finding_id: string;
  fingerprint: string;
  retest_scan_id?: string | null;
  reused_existing: boolean;
  scan_error?: string | null;
  requested_at: number;
}

function findingCommentId(scanId: string, findingIndex: number): string {
  return `${scanId}_${findingIndex}`;
}

export const findingsApi = {
  /**
   * List all findings
   */
  async list(
    params?: PaginationParams & FindingFilters
  ): Promise<FindingPage<Finding>> {
    const { vulnerability, severity, status, ...rest } = params || {};
    const limit = rest.limit ?? 50;
    const offset = rest.offset ?? 0;
    const response = await apiClient.get<unknown>('/findings', {
      params: {
        ...rest,
        severity: Array.isArray(severity) ? severity.join(',') : severity,
        status: Array.isArray(status) ? status.join(',') : status,
        vuln_type: vulnerability || undefined,
      },
    });
    return toFindingPage<Finding>(response, limit, offset);
  },

  async lifecycleSummary(scanId?: string): Promise<FindingLifecycleSummary> {
    return apiClient.get<FindingLifecycleSummary>('/findings/lifecycle/summary', {
      params: scanId ? { scan_id: scanId } : undefined,
    });
  },

  /** Server text search over endpoint, vulnerability, parameter and payload. */
  async search(
    query: string,
    params?: { severity?: string; vuln_type?: string; limit?: number; offset?: number }
  ): Promise<{ query: string; total_results: number; results: FindingRow[] }> {
    return apiClient.get('/findings/search', { params: { q: query, ...params } });
  },

  async savedFilters(): Promise<SavedFindingFilter[]> {
    return apiClient.get<SavedFindingFilter[]>('/findings/filters');
  },

  async createSavedFilter(body: {
    name: string;
    description?: string;
    filters: Record<string, unknown>;
  }): Promise<SavedFindingFilter> {
    return apiClient.post<SavedFindingFilter>('/findings/filters', body);
  },

  async deleteSavedFilter(filterId: string): Promise<{ message: string }> {
    return apiClient.delete(`/findings/filters/${encodeURIComponent(filterId)}`);
  },

  async applySavedFilter(filterId: string, limit: number, offset: number): Promise<Finding[]> {
    return apiClient.get<Finding[]>(`/findings/filters/${encodeURIComponent(filterId)}/apply`, {
      params: { limit, offset },
    });
  },

  async byStatus(status: string, limit: number, offset: number): Promise<FindingRow[]> {
    return apiClient.get<FindingRow[]>(`/findings/status/${encodeURIComponent(status)}`, {
      params: { limit, offset },
    });
  },

  async assigned(assignedTo: string | undefined, limit: number, offset: number): Promise<FindingRow[]> {
    return apiClient.get<FindingRow[]>('/findings/assigned', {
      params: { assigned_to: assignedTo || undefined, limit, offset },
    });
  },

  /**
   * Get finding details
   */
  async get(scanId: string, findingIndex: number): Promise<FindingDetail> {
    return apiClient.get<FindingDetail>(`/findings/${scanId}/${findingIndex}`);
  },

  async proof(scanId: string, findingIndex: number): Promise<FindingProof> {
    return apiClient.get<FindingProof>(`/findings/${scanId}/${findingIndex}/proof`);
  },

  async replayBundle(scanId: string, findingIndex: number): Promise<FindingReplayBundle> {
    return apiClient.get<FindingReplayBundle>(`/findings/${scanId}/${findingIndex}/replay-bundle`);
  },

  async retest(
    scanId: string,
    findingIndex: number,
    payload?: FindingRetestRequest,
    workspaceId?: string
  ): Promise<FindingRetestResponse> {
    return apiClient.post<FindingRetestResponse>(
      `/findings/${scanId}/${findingIndex}/retest`,
      payload || {},
      workspaceId ? { headers: { 'X-Workspace-Id': workspaceId } } : undefined
    );
  },

  /**
   * Retry the probe with backoff if evidence shows WAF/rate-limit
   * interference, then rebuild `proof` from refreshed signals.
   */
  async reclassify(
    scanId: string,
    findingIndex: number
  ): Promise<{ finding_id: string; proof: FindingProof; reclassified_at: number }> {
    return apiClient.post(`/findings/${scanId}/${findingIndex}/reclassify`, {});
  },

  /**
   * Update finding status
   */
  async updateStatus(
    scanId: string,
    findingIndex: number,
    statusOrUpdate: FindingStatus | FindingStatusUpdate
  ): Promise<Finding> {
    const payload =
      typeof statusOrUpdate === 'string' ? { status: statusOrUpdate } : statusOrUpdate;
    return apiClient.put<Finding>(`/findings/${scanId}/${findingIndex}/status`, payload);
  },

  /**
   * Bulk delete findings
   */
  async bulkDelete(findingIds: string[]): Promise<{ deleted_count: number }> {
    return apiClient.post('/findings/bulk/delete', { finding_ids: findingIds });
  },

  /**
   * Bulk update findings. The server answers 200 even when some ids fail; read `errors`.
   */
  async bulkUpdate(
    findingIds: string[],
    updates: { status?: string; severity?: string }
  ): Promise<{ updated_count: number; total_requested: number; errors: string[] }> {
    return apiClient.post('/findings/bulk/update', { finding_ids: findingIds, updates });
  },

  /**
   * Assign finding (assignee is a user id)
   */
  async assign(scanId: string, findingIndex: number, userId: string, comment?: string): Promise<{ assigned_to: string }> {
    return apiClient.post(`/findings/${scanId}/${findingIndex}/assign`, {
      assigned_to: userId,
      comment: comment || undefined,
    });
  },

  async unassign(scanId: string, findingIndex: number): Promise<{ message: string }> {
    return apiClient.delete(`/findings/${scanId}/${findingIndex}/assign`);
  },

  async link(scanId: string, findingIndex: number, relatedScanId: string, relatedIndex: number): Promise<{ link_id: string }> {
    return apiClient.post(`/findings/${scanId}/${findingIndex}/link`, {
      related_scan_id: relatedScanId,
      related_finding_index: relatedIndex,
    });
  },

  async unlink(scanId: string, findingIndex: number, linkId: string): Promise<unknown> {
    return apiClient.delete(`/findings/${scanId}/${findingIndex}/link/${encodeURIComponent(linkId)}`);
  },

  async verification(scanId: string, findingIndex: number): Promise<FindingVerification> {
    return apiClient.get(`/findings/${scanId}/${findingIndex}/verification`);
  },

  async statusRecord(scanId: string, findingIndex: number): Promise<FindingStatusRecord> {
    return apiClient.get(`/findings/${scanId}/${findingIndex}/status`);
  },

  async remediations(scanId: string, findingIndex: number): Promise<FindingRemediation[]> {
    return apiClient
      .get<unknown>(`/findings/${scanId}/${findingIndex}/remediation`)
      .then((res) => asArray<FindingRemediation>(res, 'remediations'));
  },

  /**
   * Verify finding
   */
  async verify(
    scanId: string,
    findingIndex: number,
    verified: boolean,
    notes?: string
  ): Promise<void> {
    return apiClient.post(`/findings/${scanId}/${findingIndex}/verify`, { verified, notes });
  },

  /**
   * Add remediation
   */
  async addRemediation(
    scanId: string,
    findingIndex: number,
    remediation: { description: string; steps: string[] }
  ): Promise<{ remediation_id: string }> {
    return apiClient.post(`/findings/${scanId}/${findingIndex}/remediation`, remediation);
  },

  async updateRemediation(
    scanId: string,
    findingIndex: number,
    remediationId: string,
    remediation: { description: string; steps: string[] }
  ): Promise<unknown> {
    return apiClient.put(
      `/findings/${scanId}/${findingIndex}/remediation/${encodeURIComponent(remediationId)}`,
      remediation
    );
  },

  /**
   * Get related findings (same endpoint or vulnerability type, same scan)
   */
  async getRelated(scanId: string, findingIndex: number): Promise<Finding[]> {
    return apiClient
      .get<unknown>(`/findings/${scanId}/${findingIndex}/related`)
      .then((res) => asArray<Finding>(res, 'related_findings'));
  },

  async links(scanId: string, findingIndex: number): Promise<FindingLink[]> {
    return apiClient
      .get<unknown>(`/findings/${scanId}/${findingIndex}/related`)
      .then((res) => asArray<FindingLink>(res, 'links'));
  },

  async listComments(scanId: string, findingIndex: number): Promise<FindingComment[]> {
    const fid = findingCommentId(scanId, findingIndex);
    return apiClient.get<FindingComment[]>(`/findings/${encodeURIComponent(fid)}/comments`).then((res) => asArray<FindingComment>(res));
  },

  async createComment(
    scanId: string,
    findingIndex: number,
    content: string,
    parentCommentId?: string | null
  ): Promise<FindingComment> {
    const fid = findingCommentId(scanId, findingIndex);
    return apiClient.post<FindingComment>(`/findings/${encodeURIComponent(fid)}/comments`, {
      content,
      parent_comment_id: parentCommentId ?? undefined,
    });
  },

  /** Edit a comment (author or admin only; enforced server side). */
  async updateComment(commentId: string, content: string): Promise<FindingComment> {
    return apiClient.put<FindingComment>(`/comments/${encodeURIComponent(commentId)}`, { content });
  },

  async deleteComment(commentId: string): Promise<unknown> {
    return apiClient.delete(`/comments/${encodeURIComponent(commentId)}`);
  },

  /**
   * Export findings. The server reads severity, vuln_type and scan_id only.
   */
  async export(
    format: 'json' | 'csv' | 'xlsx',
    filters?: { severity?: string; vuln_type?: string; scan_id?: string }
  ): Promise<Blob> {
    const response = await apiClient.getInstance().get('/findings/export', {
      params: { format, ...filters },
      responseType: 'blob',
    });
    return response.data;
  },

  // --- Next-gen finding actions (increment 2) --- //
  async generateNarrative(scanId: string, findingIndex: number): Promise<{
    source: 'local_llm' | 'template'; text: string; model?: string | null; available: boolean;
  }> {
    return apiClient.post(`/findings/${encodeURIComponent(scanId)}/${findingIndex}/narrative`, {});
  },

  async activeVerify(scanId: string, findingIndex: number): Promise<{
    scan_id: string; finding_index: number;
    active_verification: {
      ran: boolean; confirmed: boolean | null; signal: string; note: string;
      evidence: Record<string, unknown>; duration_ms: number; read_only: boolean;
    };
  }> {
    return apiClient.post(`/findings/${encodeURIComponent(scanId)}/${findingIndex}/active-verify`, {});
  },

  async downloadReproBundle(scanId: string, findingIndex: number): Promise<Blob> {
    const response = await apiClient.getInstance().get(
      `/findings/${encodeURIComponent(scanId)}/${findingIndex}/repro-bundle.zip`,
      { responseType: 'blob' },
    );
    return response.data;
  },

  async exploitIntel(scanId: string, findingIndex: number): Promise<{ exploit_intel: Record<string, any> }> {
    return apiClient.post(`/findings/${encodeURIComponent(scanId)}/${findingIndex}/exploit-intel`, {});
  },

  async captureScreenshot(scanId: string, findingIndex: number): Promise<Blob> {
    const response = await apiClient.getInstance().post(
      `/findings/${encodeURIComponent(scanId)}/${findingIndex}/screenshot`, {},
      { responseType: 'blob' },
    );
    return response.data;
  },

  async aiTriage(scanId: string): Promise<{
    scan_id: string; source: 'local_llm' | 'template'; summary: string;
    counts: Record<string, number>; ranked: Array<Record<string, any>>;
  }> {
    return apiClient.post(`/findings/${encodeURIComponent(scanId)}/ai-triage`, {});
  },

  async oobScan(scanId: string): Promise<{
    scan_id: string; target: string; available: boolean; sent: number; reason?: string;
    collaborator?: string; parameters_tested?: number;
    confirmed: Array<{ parameter: string; payload_class: string; protocol: string; remote_address?: string; evidence: string }>;
  }> {
    return apiClient.post(`/findings/${encodeURIComponent(scanId)}/oob-scan`, {});
  },

  async autoVerifyScan(scanId: string): Promise<{
    scan_id: string; verified: number; confirmed: number; skipped: number;
    attack_chain: Record<string, any>;
  }> {
    return apiClient.post(`/findings/${encodeURIComponent(scanId)}/auto-verify`, {});
  },

  async attackChain(scanId: string): Promise<{
    scan_id: string; confidence: string; finding_count: number; narrative: string;
    chain: Array<Record<string, any>>;
    stages: Array<{ stage: string; label: string; count: number; findings: Array<Record<string, any>> }>;
  }> {
    return apiClient.get(`/findings/${encodeURIComponent(scanId)}/attack-chain`);
  },
};
