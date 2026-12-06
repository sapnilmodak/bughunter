import { apiClient } from './client';
import type { Agent, AgentDetail, AuditEvent, ChainCheck, Enrollment, Page, Revocation, Session } from './redteam-ops';

export type { Agent, AgentDetail, AuditEvent, ChainCheck, Enrollment, Page, Revocation };
type Q = Record<string, string | number | boolean | undefined>;
const B = '/agents';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export const FLEET_PERMISSIONS = { read: 'agents:read', operate: 'agents:operate', admin: 'agents:admin' } as const;

/** siorf/agentfleet/fleet.py overview: every number is a COUNT over stored records. */
export interface FleetOverview {
  agents: { total: number; enrolled: number; online: number; offline: number; degraded: number; revoked: number; never_seen: number; by_health: Record<string, number> };
  enrollments_pending: number; certificate_warnings: number; certificate_warning_days: number; update_failures: number; deployments: Record<string, number>;
  policy_compliance: { enrolled: number; with_valid_policy: number; percent: number | null }; diagnostics: Record<string, number>; sources: string;
}
export interface FleetFields { policy_id: string | null; policy_version: number | null; policy_valid_until: number | null; release_version: string | null; platform: string | null; last_sync_at: number | null; update_status: string | null; update_detail: string | null; inventory_at: number | null; policy_state?: 'none' | 'applied' | 'expired' }
export interface FleetAgent extends Agent { fleet: FleetFields }
export interface TaskBrief { task_id: string; capability_id: string; capability_version: string; status: string; created_at: number; ended_at: number | null; error: string | null }
export interface FleetAgentDetail extends AgentDetail {
  fleet: FleetFields; policy: { policy_id: string; name: string; status: string; current_version: number; assigned_version: number; assignment: 'agent' | 'campaign' } | null; recent_tasks: TaskBrief[];
  updates: { deployment_id: string; status: string; detail: string | null; updated_at: number; version: string }[];
}
export interface Inventory { agent_id: string; snapshots: Record<'os' | 'software', { collected_at: number; received_at: number; sha256: string; data: Record<string, any> } | null>; last_report: Record<string, any>; note: string }
export interface HealthSummary {
  agents_enrolled: number; stale_or_offline: { agent_id: string; state: string; last_seen_at: number | null }[]; versions: Record<string, number>;
  resources: Record<'cpu_pct' | 'mem_pct' | 'disk_pct', { avg: number; max: number; samples: number } | null>; certificate_warnings: { agent_id: string; days_remaining: number }[]; note: string;
}
export interface Publisher { publisher_id: string; name: string; purpose: 'capability' | 'release'; key_fingerprint: string; status: string; created_by: string; created_at: number; revoked_at: number | null; revoke_reason: string | null }
export interface Capability {
  capability_id: string; version: string; name: string; description: string; category: string; platforms: string[]; limits: { timeout_seconds: number; max_output_bytes: number }; required_permissions: string[];
  expected_outputs: string[]; input_schema: Record<string, any>; status: string; publisher_id: string; manifest_sha256: string; registered_at: number; revoked_at: number | null; revoke_reason: string | null;
  verification?: { ok: boolean; problems: string[] };
}
export interface CapabilityList { items: Capability[]; total: number; catalog: string[] }
export interface PolicyBody {
  allowed_capabilities: { capability_id: string; version: string; manifest_sha256?: string }[]; limits: { max_concurrent: number; max_timeout_seconds: number; max_output_bytes: number };
  intervals: { heartbeat_seconds: number; sync_seconds: number; inventory_seconds: number }; network_allowlist: string[];
  config: { log_level: string; update_channel: 'stable' | 'canary'; allow_downgrade: boolean; offline_grace_seconds: number }; release_keys?: string[];
}
export interface PolicyVersion { version: number; valid_from: number; valid_until: number; created_by: string; created_at: number; body_sha256: string; body: PolicyBody; expired: boolean }
export interface PolicyAssignment { assignment_id: string; version: number; campaign_id: string; agent_id: string | null; status: string; assigned_by: string; assigned_at: number; revoked_at: number | null }
export interface FleetPolicy {
  policy_id: string; campaign_id: string; name: string; status: string; current_version: number; created_by: string; created_at: number; revoked_at: number | null; revoke_reason: string | null;
  active_assignments?: number; versions?: PolicyVersion[]; assignments?: PolicyAssignment[];
}
export interface TaskResult { result_id: string; status: string; output: Record<string, any>; output_sha256: string; evidence_artifact_id: string | null; received_at: number }
export interface Diagnostic {
  task_id: string; campaign_id: string; agent_id: string; asset_id: string; capability_id: string; capability_version: string; status: string; requested_by: string; policy_id: string | null; policy_version: number | null;
  not_after: number; created_at: number; delivered_at: number | null; ended_at: number | null; cancel_requested_at: number | null; error: string | null; result_id: string | null; correlation_id: string;
  params: Record<string, any>; authorization: Record<string, any>; result?: TaskResult;
}
export interface Release { release_id: string; version: string; channel: string; platform: string; artifact_sha256: string; artifact_size: number; min_agent_version: string | null; status: string; publisher_id: string; created_by: string; created_at: number; revoked_at: number | null; revoke_reason: string | null; verification: { ok: boolean; problems: string[] } }
export interface Deployment {
  deployment_id: string; name: string; version?: string; channel?: string; status: string; stage: number; strategy: { stages: number[] }; counts: Record<string, number>; campaign_id: string; created_at?: number;
  release?: Release; targets?: { agent_id: string; stage: number; status: string; detail: string | null; updated_at: number }[]; created_by?: string; updated_at?: number;
}

export const fleetApi = {
  overview: (ws: string) => apiClient.get<FleetOverview>(`${B}/overview`, w(ws)),
  healthSummary: (ws: string) => apiClient.get<HealthSummary>(`${B}/health/summary`, w(ws)),
  audit: (ws: string, p?: Q) => apiClient.get<Page<AuditEvent>>(`${B}/audit`, w(ws, p)),
  verifyAudit: (ws: string) => apiClient.get<ChainCheck>(`${B}/audit/verify`, w(ws)),
  agents: (ws: string, p?: Q) => apiClient.get<Page<FleetAgent>>(`${B}`, w(ws, p)),
  agent: (ws: string, id: string) => apiClient.get<FleetAgentDetail>(`${B}/${id}`, w(ws)),
  inventory: (ws: string, id: string) => apiClient.get<Inventory>(`${B}/${id}/inventory`, w(ws)),
  agentHealth: (ws: string, id: string, limit = 100) => apiClient.get<{
    agent_id: string; health: Agent['health']; note: string;
    history: { obs_id: string; session_id: string | null; observed_at: number; status: string; agent_version: string | null; connection_status: string | null; resources: Record<string, unknown> }[];
  }>(`${B}/${id}/health`, w(ws, { limit })),
  agentSessions: (ws: string, id: string, p?: Q) => apiClient.get<Page<Session>>(`${B}/${id}/sessions`, w(ws, p)),
  compatibleValidations: (ws: string, id: string) => apiClient.get<{
    items: { capability_id: string; version: string; compatible: boolean; reason?: string; policy_version?: number }[];
  }>(`${B}/${id}/compatible-validations`, w(ws)),
  relevantIntelligence: (ws: string, id: string) => apiClient.get<{
    items: { finding_id: string; title: string; severity: string; verification_status: string; cve_id: string }[];
    has_more: boolean;
  }>(`${B}/${id}/relevant-intelligence`, w(ws)),
  revokeAgent: (ws: string, id: string, reason: string) => apiClient.post<Revocation>(`${B}/${id}/revoke`, { reason }, w(ws)),
  enrollments: (ws: string, p?: Q) => apiClient.get<Page<Enrollment>>(`${B}/enrollment/requests`, w(ws, p)),
  createEnrollment: (ws: string, body: Record<string, any>) => apiClient.post<{ enrollment_id: string; agent_id: string; enrollment_token: string; expires_at: number; status: string }>(`${B}/enrollment/requests`, body, w(ws)),
  revokeEnrollment: (ws: string, id: string, reason: string) => apiClient.post<Revocation>(`${B}/enrollment/requests/${id}/revoke`, { reason }, w(ws)),
  publishers: (ws: string) => apiClient.get<{ items: Publisher[] }>(`${B}/publishers`, w(ws)),
  addPublisher: (ws: string, body: { name: string; purpose: 'capability' | 'release'; public_key_pem: string }) => apiClient.post<Publisher>(`${B}/publishers`, body, w(ws)),
  revokePublisher: (ws: string, id: string, reason: string) => apiClient.post<Publisher>(`${B}/publishers/${id}/revoke`, { reason }, w(ws)),
  capabilities: (ws: string, p?: Q) => apiClient.get<CapabilityList>(`${B}/capabilities`, w(ws, p)),
  registerCapability: (ws: string, body: { manifest: Record<string, any>; signature: string; publisher: string }) => apiClient.post<Capability>(`${B}/capabilities`, body, w(ws)),
  revokeCapability: (ws: string, body: { capability_id: string; version?: string; reason: string }) => apiClient.post<{ capability_id: string; revoked_versions: string[] }>(`${B}/capabilities/revoke`, body, w(ws)),
  policies: (ws: string, p?: Q) => apiClient.get<Page<FleetPolicy>>(`${B}/policies`, w(ws, p)),
  policy: (ws: string, id: string) => apiClient.get<FleetPolicy>(`${B}/policies/${id}`, w(ws)),
  createPolicy: (ws: string, body: { campaign_id: string; name: string; body: PolicyBody; valid_days: number }) => apiClient.post<FleetPolicy>(`${B}/policies`, body, w(ws)),
  newPolicyVersion: (ws: string, id: string, body: PolicyBody, valid_days: number) => apiClient.post<FleetPolicy>(`${B}/policies/${id}/versions`, { body, valid_days }, w(ws)),
  assignPolicy: (ws: string, id: string, body: { version?: number; agent_id?: string }) => apiClient.post<{ assignment_id: string }>(`${B}/policies/${id}/assign`, body, w(ws)),
  revokePolicy: (ws: string, id: string, reason: string) => apiClient.post<FleetPolicy>(`${B}/policies/${id}/revoke`, { reason }, w(ws)),
  diagnostics: (ws: string, p?: Q) => apiClient.get<Page<Diagnostic>>(`${B}/diagnostics`, w(ws, p)),
  diagnostic: (ws: string, id: string) => apiClient.get<Diagnostic>(`${B}/diagnostics/${id}`, w(ws)),
  createDiagnostic: (ws: string, body: { agent_id: string; capability_id: string; version?: string; params: Record<string, any>; ttl_seconds?: number }) => apiClient.post<Diagnostic>(`${B}/diagnostics`, body, w(ws)),
  cancelDiagnostic: (ws: string, id: string, reason: string) => apiClient.post<Diagnostic>(`${B}/diagnostics/${id}/cancel`, { reason }, w(ws)),
  updates: (ws: string, p?: Q) => apiClient.get<{ releases: Page<Release>; deployments: Page<Deployment> }>(`${B}/updates`, w(ws, p)),
  registerRelease: (ws: string, body: { version: string; channel: 'stable' | 'canary'; platform: 'linux' | 'windows' | 'container'; artifact_b64: string; signature: string; publisher: string; min_agent_version?: string }) => apiClient.post<Release>(`${B}/updates`, body, w(ws)),
  release: (ws: string, id: string) => apiClient.get<Release>(`${B}/updates/${id}`, w(ws)),
  revokeRelease: (ws: string, id: string, reason: string) => apiClient.post<Release>(`${B}/updates/${id}/revoke`, { reason }, w(ws)),
  createDeployment: (ws: string, releaseId: string, body: { campaign_id: string; name?: string; stages?: number[] }) => apiClient.post<Deployment>(`${B}/updates/${releaseId}/deployments`, body, w(ws)),
  deployments: (ws: string, p?: Q) => apiClient.get<Page<Deployment>>(`${B}/deployments`, w(ws, p)),
  deployment: (ws: string, id: string) => apiClient.get<Deployment>(`${B}/deployments/${id}`, w(ws)),
  deploymentAction: (ws: string, id: string, action: 'promote' | 'pause' | 'resume' | 'rollback', reason: string) => apiClient.post<Deployment>(`${B}/deployments/${id}/${action}`, { reason }, w(ws)),
};
