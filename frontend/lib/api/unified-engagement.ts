import { apiClient } from './client';

export interface ExecutionGate {
  auto_executable: boolean;
  mode: 'operator_gated' | 'review_only';
  action?: string;
  requires: string[];
  endpoint?: string | null;
  note: string;
}

export interface UnifiedFinding {
  vulnerability: string;
  type: string;
  description: string;
  endpoint: string;
  severity: string;
  source_scan_type: string;
  confidence?: number;
  execution: ExecutionGate;
  source_ref?: Record<string, unknown>;
}

export interface UnifiedChainStep {
  finding_index: number;
  vulnerability: string;
  endpoint: string;
  severity: string;
  execution: ExecutionGate;
}

export interface UnifiedChain {
  chain_id: string;
  target: string;
  severity: string;
  summary: string;
  steps: UnifiedChainStep[];
  execution: ExecutionGate;
}

export interface UnifiedSource {
  module: string;
  status: string;
  reason?: string;
  finding_count?: number;
  scan_id?: string;
  recon_id?: string;
  analysis_id?: string;
  audit_id?: string;
}

export interface UnifiedPlan {
  engagement_id: string;
  name?: string;
  findings: UnifiedFinding[];
  graph: Record<string, unknown>;
  chains: UnifiedChain[];
  summary: {
    total_findings: number;
    by_source: Record<string, number>;
    by_severity: Record<string, number>;
    chain_count: number;
    operator_gated_steps: number;
    auto_executed_steps: number;
  };
  execution_policy: { auto_execute: boolean; statement: string };
  sources: UnifiedSource[];
}

export interface EngagementRequest {
  name: string;
  scan_ids: string[];
  recon_ids: string[];
  binary_ids: string[];
  audit_ids: string[];
}

export interface UnifiedCapabilities {
  combines: string[];
  produces: string;
  execution_policy: { auto_execute: boolean; statement: string };
}

export interface ExecutionHandoff {
  fires_from_here: boolean;
  fire_endpoint: string | null;
  fire_permission: string;
  requires: string[];
  note: string;
}

export interface ExecutionRequest {
  request_id: string;
  engagement_id: string;
  step: UnifiedFinding | Record<string, unknown>;
  target: string;
  operation: string | null;
  action: string | null;
  status: 'requested' | 'cancelled' | 'rejected' | 'executed';
  requested_by: string | null;
  requested_at: number | null;
  decided_by: string | null;
  decided_at: number | null;
  note: string | null;
  result_ref: Record<string, unknown> | null;
  handoff: ExecutionHandoff;
}

export const unifiedEngagementApi = {
  /** What the feature combines and, explicitly, its no-auto-execute policy. */
  async capabilities(): Promise<UnifiedCapabilities> {
    return apiClient.get<UnifiedCapabilities>('/unified-engagement/capabilities');
  },

  /**
   * Combine the chosen already-run artifacts (web/DAST, recon, binary/APK,
   * code audit) into ONE cross-module attack-path plan. Reasoning only - the
   * plan never fires anything; active steps carry an operator gate.
   */
  async buildPlan(req: EngagementRequest): Promise<UnifiedPlan> {
    return apiClient.post<UnifiedPlan>('/unified-engagement/plan', req);
  },

  /**
   * Record an operator's request to execute ONE active step. This fires
   * nothing: the response's `handoff` names the admin-only (poc:execute)
   * endpoint that actually fires it. A review-only step is rejected (400).
   */
  async requestExecution(engagementId: string, step: UnifiedFinding | Record<string, unknown>): Promise<ExecutionRequest> {
    return apiClient.post<ExecutionRequest>('/unified-engagement/execution/request', {
      engagement_id: engagementId,
      step,
    });
  },

  async listExecutionRequests(engagementId?: string, status?: string): Promise<{ requests: ExecutionRequest[] }> {
    return apiClient.get<{ requests: ExecutionRequest[] }>('/unified-engagement/execution/requests', {
      params: { engagement_id: engagementId, status },
    });
  },

  async cancelExecutionRequest(requestId: string): Promise<ExecutionRequest> {
    return apiClient.post<ExecutionRequest>(`/unified-engagement/execution/requests/${requestId}/cancel`);
  },
};
