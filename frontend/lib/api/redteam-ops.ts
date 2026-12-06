import { apiClient } from './client';

type Q = Record<string, string | number | boolean | undefined>;
const B = '/redteam';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }
export type Health = 'healthy' | 'degraded' | 'unhealthy' | 'unknown';

export interface Controller {
  controller_id: string; workspace_id: string; campaign_id: string; controller_name: string; controller_type: 'internal' | 'remote'; deployment_environment: string; version: string | null;
  endpoint_reference: string | null; certificate_reference: string | null; status: string; observed_state: string; health_status: Health; last_health_check: number | null; last_healthy_at: number | null;
  revoked_at: number | null; revoke_reason: string | null; created_by: string; created_at: number; updated_at: number; row_version: number; config: Record<string, any>; state_note: string;
  endpoints?: Endpoint[]; agents?: number; live_sessions?: number;
}
export interface Endpoint {
  endpoint_id: string; workspace_id: string; controller_id: string; campaign_id: string; endpoint_name: string; protocol: 'https' | 'mtls'; hostname: string; port: number; certificate_reference: string | null;
  connection_limit: number; status: string; health_status: Health; last_health_check: number | null; expires_at: number | null; deactivated_at: number | null; created_by: string; created_at: number; updated_at: number;
  row_version: number; allowed_networks: string[]; enrollment_policy: Record<string, any>; listener_started_by_platform: boolean;
  validation?: { level: 'error' | 'warning'; message: string }[]; live_sessions?: number;
}
export interface Enrollment {
  enrollment_id: string; workspace_id: string; campaign_id: string; controller_id: string; endpoint_id: string | null; asset_id: string; agent_id: string; agent_name: string; status: string; expires_at: number;
  requested_by: string; created_at: number; enrolled_at: number | null; revoked_at: number | null; revoke_reason: string | null; remote_addr: string | null; scope_decision: Record<string, any>;
  certificates?: AgentCert[]; history?: AuditEvent[];
}
export interface AgentCert { serial: string; fingerprint: string; not_before: number; not_after: number; status: string; state: string; days_remaining: number; revoked_at: number | null; revoke_reason: string | null; issued_by: string }
export interface Agent {
  agent_id: string; workspace_id: string; campaign_id: string; asset_id: string; controller_id: string; endpoint_id: string | null; agent_name: string; agent_version: string | null; hostname: string | null;
  operating_system: string | null; architecture: string | null; enrollment_status: string; registered_at: number; last_seen_at: number | null; last_health_status: string | null; revoked_at: number | null;
  expiration_time: number | null; health: { state: string; reported: string | null; last_seen_at: number | null };
  certificate?: { serial: string; fingerprint: string; not_after: number; days_remaining: number; state: string };
}
export interface AgentDetail extends Agent {
  last_report: Record<string, any>; enrollment_history: Enrollment[]; certificates: AgentCert[]; recent_sessions: Session[]; revocations: Revocation[];
}
export interface Session {
  session_id: string; agent_id: string; controller_id: string; endpoint_id: string | null; campaign_id: string; authenticated_identity: string; cert_serial: string; connection_status: string;
  connected_at: number | null; last_seen_at: number | null; disconnected_at: number | null; expiration_time: number; max_expiration_time: number; termination_reason: string | null; remote_addr: string | null; created_at: number;
  history?: AuditEvent[];
}
export interface Revocation {
  revocation_id: string; campaign_id: string | null; resource_kind: string; resource_id: string; state: string; reason: string; requested_by: string; requested_at: number; enforced_at: number | null; attempts: number;
  last_error: string | null; enforcement: { remote_confirmed?: boolean; note?: string; [k: string]: any };
}
export interface Certificate {
  cert_id: string; purpose: string; subject: string; fingerprint: string; serial: string; not_before: number; not_after: number; status: string; state: string; days_remaining: number;
  bound_to_kind: string | null; bound_to_id: string | null; key_reference: string | null; registered_by: string; registered_at: number; revoked_at: number | null; revoke_reason: string | null;
}
export interface CertPage extends Page<Certificate> { summary: Record<string, number> }
export interface TrustAnchor { anchor_id: string; name: string; source: string; fingerprint: string; not_after: number; status: string; subject?: string; added_by?: string; added_at?: number }
export interface AuditEvent { seq: number; event_id: string; campaign_id: string | null; event_type: string; actor: string; resource_kind: string | null; resource_id: string | null; result: string; occurred_at: number; correlation_id: string; entry_hash: string; payload: Record<string, any> }
export interface ChainCheck { ok: boolean; checked: number; first_bad_seq: number | null; reason: string | null }
export interface Overview {
  controllers: { registered: number; by_status: Record<string, number>; healthy: number; degraded: number; unhealthy: number };
  endpoints: { total: number; active: number; unhealthy: number };
  agents: { registered: number; enrolled: number; revoked: number; pending: number };
  sessions: { by_state: Record<string, number>; connected: number; expired: number; revoked: number };
  enrollments: { pending: number; enrolled: number }; revocations: Record<string, number>;
  certificates: { summary: Record<string, number>; alerts: Certificate[]; agent_ca_provisioned: boolean };
  recent_events: Pick<AuditEvent, 'seq' | 'event_type' | 'actor' | 'resource_kind' | 'resource_id' | 'result' | 'occurred_at' | 'campaign_id'>[]; sources: string; scope: string;
}
export interface HealthObs { obs_id: string; checked_at: number; overall: Health; checks: Record<string, { status: string; detail: string }>; error: string | null; duration_ms: number | null; observed_state?: string }
export interface ControllerHealth { controller_id: string; status: string; observed_state: string; health_status: Health; last_health_check: number | null; last_successful_check: number | null; degradation_reasons: string[]; last_error: string | null; history: HealthObs[] }
export interface HealthOverview {
  controllers: { controller_id: string; controller_name: string; status: string; observed_state: string; health_status: Health; last_health_check: number | null }[];
  endpoints: { endpoint_id: string; endpoint_name: string; status: string; health_status: Health; last_health_check: number | null }[];
  controller_timeline: { controller_id: string; checked_at: number; overall: Health; observed_state: string }[]; failures_24h: { event_type: string; n: number }[]; sessions: Record<string, number>;
  recent_errors: { seq: number; event_type: string; occurred_at: number; resource_kind: string | null; resource_id: string | null; payload: Record<string, any> }[]; authentication_failures_24h: number;
}

export type TaskStatus = 'QUEUED' | 'DISPATCHED' | 'COMPLETED' | 'FAILED' | 'CANCELLED' | 'EXPIRED';
export const TASK_COMMAND_TYPES = ['shell_exec', 'file_download', 'file_upload', 'sysinfo', 'custom'] as const;
export const PRIVILEGED_TASK_COMMANDS = new Set(['shell_exec', 'custom']);
export interface AgentTask {
  task_id: string; workspace_id: string; campaign_id: string; agent_id: string; controller_id: string; command_type: (typeof TASK_COMMAND_TYPES)[number]; status: TaskStatus; issued_by: string;
  command: string | null; parameters: Record<string, any>; result: Record<string, any> | null; result_status: string | null; error: string | null;
  created_at: number; dispatched_at: number | null; completed_at: number | null; expires_at: number; row_version: number;
}

export const OPS_PERMISSIONS = { read: 'agents:read', operate: 'agents:operate', admin: 'agents:admin' } as const;

export const opsApi = {
  overview: (ws: string) => apiClient.get<Overview>(`${B}/operations/overview`, w(ws)),
  healthOverview: (ws: string) => apiClient.get<HealthOverview>(`${B}/operations/health`, w(ws)),
  // controllers
  controllers: (ws: string, p?: Q) => apiClient.get<Page<Controller>>(`${B}/controllers`, w(ws, p)),
  controller: (ws: string, id: string) => apiClient.get<Controller>(`${B}/controllers/${id}`, w(ws)),
  createController: (ws: string, body: Record<string, any>) => apiClient.post<Controller>(`${B}/controllers`, body, w(ws)),
  patchController: (ws: string, id: string, body: Record<string, any>) => apiClient.patch<Controller>(`${B}/controllers/${id}`, body, w(ws)),
  startController: (ws: string, id: string) => apiClient.post<Controller>(`${B}/controllers/${id}/start`, {}, w(ws)),
  maintenance: (ws: string, id: string, on: boolean) => apiClient.post<Controller>(`${B}/controllers/${id}/maintenance`, { on }, w(ws)),
  controllerHealth: (ws: string, id: string) => apiClient.get<ControllerHealth>(`${B}/controllers/${id}/health`, w(ws)),
  checkController: (ws: string, id: string) => apiClient.post<any>(`${B}/controllers/${id}/health-check`, {}, w(ws)),
  deactivateController: (ws: string, id: string, reason: string) => apiClient.post<Controller>(`${B}/controllers/${id}/deactivate`, { reason }, w(ws)),
  revokeController: (ws: string, id: string, reason: string) => apiClient.post<Revocation>(`${B}/controllers/${id}/revoke`, { reason }, w(ws)),
  // endpoints
  endpoints: (ws: string, p?: Q) => apiClient.get<Page<Endpoint>>(`${B}/endpoints`, w(ws, p)),
  endpoint: (ws: string, id: string) => apiClient.get<Endpoint>(`${B}/endpoints/${id}`, w(ws)),
  createEndpoint: (ws: string, body: Record<string, any>) => apiClient.post<Endpoint>(`${B}/endpoints`, body, w(ws)),
  patchEndpoint: (ws: string, id: string, body: Record<string, any>) => apiClient.patch<Endpoint>(`${B}/endpoints/${id}`, body, w(ws)),
  activateEndpoint: (ws: string, id: string) => apiClient.post<Endpoint>(`${B}/endpoints/${id}/activate`, {}, w(ws)),
  deactivateEndpoint: (ws: string, id: string, reason: string) => apiClient.post<Endpoint>(`${B}/endpoints/${id}/deactivate`, { reason }, w(ws)),
  revokeEndpoint: (ws: string, id: string, reason: string) => apiClient.post<Revocation>(`${B}/endpoints/${id}/revoke`, { reason }, w(ws)),
  checkEndpoint: (ws: string, id: string) => apiClient.post<any>(`${B}/endpoints/${id}/health-check`, {}, w(ws)),
  endpointHealth: (ws: string, id: string) => apiClient.get<{ history: HealthObs[]; health_status: Health }>(`${B}/endpoints/${id}/health`, w(ws)),
  // enrollment
  enrollments: (ws: string, p?: Q) => apiClient.get<Page<Enrollment>>(`${B}/enrollment/requests`, w(ws, p)),
  enrollment: (ws: string, id: string) => apiClient.get<Enrollment>(`${B}/enrollment/requests/${id}`, w(ws)),
  createEnrollment: (ws: string, body: Record<string, any>) => apiClient.post<{ enrollment_id: string; agent_id: string; enrollment_token: string; expires_at: number; status: string }>(`${B}/enrollment/requests`, body, w(ws)),
  generatePayload: (ws: string, body: Record<string, any>) => apiClient.post<{ format: string; agent_id: string; enrollment_id: string; controller_endpoint: string | null; ca_pem: string; enrollment_token: string; token_expires_at: number; note: string }>(`${B}/enrollment/requests/payload`, body, w(ws)),
  revokeEnrollment: (ws: string, id: string, reason: string) => apiClient.post<Revocation>(`${B}/enrollment/requests/${id}/revoke`, { reason }, w(ws)),
  // agents
  agents: (ws: string, p?: Q) => apiClient.get<Page<Agent>>(`${B}/agents`, w(ws, p)),
  agent: (ws: string, id: string) => apiClient.get<AgentDetail>(`${B}/agents/${id}`, w(ws)),
  agentHealth: (ws: string, id: string) => apiClient.get<{ health: Agent['health']; history: { obs_id: string; observed_at: number; status: string; agent_version: string | null; resources: Record<string, any> }[]; note: string }>(`${B}/agents/${id}/health`, w(ws)),
  agentCertificates: (ws: string, id: string) => apiClient.get<{ items: AgentCert[] }>(`${B}/agents/${id}/certificates`, w(ws)),
  agentSessions: (ws: string, id: string, p?: Q) => apiClient.get<Page<Session>>(`${B}/agents/${id}/sessions`, w(ws, p)),
  revokeAgent: (ws: string, id: string, reason: string) => apiClient.post<Revocation>(`${B}/agents/${id}/revoke`, { reason }, w(ws)),
  rotateCertificate: (ws: string, id: string, ttl_seconds = 3600) => apiClient.post<{ enrollment_token: string; token_expires_at: number }>(`${B}/agents/${id}/rotate-certificate`, { ttl_seconds }, w(ws)),
  // tasks (queued commands, delivered through the agent's own signed heartbeat; privileged command types need agents:admin)
  queueTask: (ws: string, agentId: string, body: { command_type: string; command?: string; parameters?: Record<string, any>; ttl_seconds?: number }) => apiClient.post<AgentTask>(`${B}/agents/${agentId}/tasks`, body, w(ws)),
  agentTasks: (ws: string, agentId: string, p?: Q) => apiClient.get<Page<AgentTask>>(`${B}/agents/${agentId}/tasks`, w(ws, p)),
  tasks: (ws: string, p?: Q) => apiClient.get<Page<AgentTask>>(`${B}/tasks`, w(ws, p)),
  task: (ws: string, id: string) => apiClient.get<AgentTask>(`${B}/tasks/${id}`, w(ws)),
  cancelTask: (ws: string, id: string, reason: string) => apiClient.post<AgentTask>(`${B}/tasks/${id}/cancel`, { reason }, w(ws)),
  // sessions
  sessions: (ws: string, p?: Q) => apiClient.get<Page<Session>>(`${B}/sessions`, w(ws, p)),
  session: (ws: string, id: string) => apiClient.get<Session>(`${B}/sessions/${id}`, w(ws)),
  terminateSession: (ws: string, id: string, reason: string) => apiClient.post<Revocation>(`${B}/sessions/${id}/terminate`, { reason }, w(ws)),
  // certificates
  certificates: (ws: string, p?: Q) => apiClient.get<CertPage>(`${B}/certificates`, w(ws, p)),
  certificateOverview: (ws: string) => apiClient.get<{ summary: Record<string, number>; warnings: Certificate[]; trust_anchors: TrustAnchor[]; agent_ca_provisioned: boolean }>(`${B}/certificates/overview`, w(ws)),
  registerCertificate: (ws: string, body: Record<string, any>) => apiClient.post<Certificate>(`${B}/certificates`, body, w(ws)),
  revokeCertificate: (ws: string, serial: string, reason: string) => apiClient.post<Revocation>(`${B}/certificates/${serial}/revoke`, { reason }, w(ws)),
  trustAnchors: (ws: string) => apiClient.get<{ items: TrustAnchor[] }>(`${B}/trust-anchors`, w(ws)),
  validateChain: (ws: string, pem: string, purpose: 'client' | 'server') => apiClient.post<{ valid: boolean; issuer: string | null; fingerprint: string; problems: string[]; min_tls: string }>(`${B}/certificates/validate-chain`, { pem, purpose }, w(ws)),
  addTrustAnchor: (ws: string, name: string, pem: string) => apiClient.post<{ anchor_id: string }>(`${B}/trust-anchors`, { name, pem }, w(ws)),
  removeTrustAnchor: (ws: string, id: string) => apiClient.delete(`${B}/trust-anchors/${id}`, w(ws)),
  revocations: (ws: string, p?: Q) => apiClient.get<Page<Revocation>>(`${B}/revocations`, w(ws, p)),
  // audit
  audit: (ws: string, p?: Q) => apiClient.get<Page<AuditEvent>>(`${B}/operations/audit`, w(ws, p)),
  verifyAudit: (ws: string) => apiClient.get<ChainCheck>(`${B}/operations/audit/verify`, w(ws)),
  exportAudit: (ws: string, p?: Q) => apiClient.get<{ format: string; content: AuditEvent[]; count: number }>(`${B}/operations/audit/export`, w(ws, { format: 'json', ...p })),
};
