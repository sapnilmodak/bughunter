import { apiClient } from './client';

type Q = Record<string, string | number | boolean | undefined>;
const B = '/campaigns';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export const CAMPAIGN_PERMISSIONS = {
  read: 'campaign:read', manage: 'campaign:manage', approve: 'campaign:approve', suspend: 'campaign:suspend',
  evidenceRead: 'evidence:read', evidenceWrite: 'evidence:write', evidenceExport: 'evidence:export', evidenceAdmin: 'evidence:admin',
  agentsRead: 'agents:read', agentsAdmin: 'agents:admin', idpAdmin: 'idp:admin',
} as const;

export type CampaignStatus = 'draft' | 'pending_approval' | 'approved' | 'active' | 'suspended' | 'completed' | 'expired' | 'cancelled';
export interface CampaignSummary { campaign_id: string; name: string; status: CampaignStatus; starts_at: number | null; expires_at: number | null; created_by: string; created_at: number; updated_at: number }
export interface ScopeItem { scope_id: string; kind: 'include' | 'exclude'; target_type: string; value: string; added_by: string; added_at: number }
export interface Vote { voter: string; decision: string; comment: string | null; created_at: number }
export interface Approval { approval_id: string; kind: string; requested_by: string; required_approvals: number; status: string; created_at: number; decided_at: number | null; subject: Record<string, any>; votes: Vote[] }
export interface Roe { roe_id: string; version: number; digest: string; status: string; proposed_by: string; created_at: number; rules: Record<string, any> }
export interface Campaign extends CampaignSummary {
  workspace_id: string; description: string | null; objectives: string[]; suspended_by: string | null; suspended_reason: string | null; suspended_at: number | null; version: number;
  scope: ScopeItem[]; roe: Roe[]; members: { user_id: string; op_role: string; added_by: string; added_at: number }[]; approvals: Approval[];
}
export interface ChainCheck { ok: boolean; checked: number; first_bad_seq: number | null; reason: string | null; head: { seq: number; entry_hash: string } | null }
export interface TimelineEntry { seq: number; at: number; type: string; actor: string; correlation_id: string; summary: string; evidence: { artifact_id: string; version: number; sha256: string }[] }
export interface Replay {
  campaign_id: string; integrity: ChainCheck; events_total: number; events_replayed: number; historical: boolean; as_of_seq: number; state: Record<string, any>; state_digest: string; deterministic: boolean;
  timeline?: TimelineEntry[]; drift_vs_live?: Record<string, any>[]; consistent_with_live?: boolean; evidence_association: { ok: boolean; checked: number; mismatched: any[] }; valid: boolean; re_executed_nothing: boolean;
}
export interface Compare { a: { seq: number; digest: string }; b: { seq: number; digest: string }; identical: boolean; differences: { path: string; change: string; from?: any; to?: any }[]; events_between: { seq: number; type: string; actor: string }[]; integrity_ok: boolean }
export interface AuditTrail { integrity: ChainCheck; next_after_seq: number | null; events: { seq: number; event_id: string; event_type: string; actor: string; occurred_at: number; correlation_id: string; entry_hash: string; payload: Record<string, any> }[] }

export interface ArtifactVersion { version: number; sha256: string; size_bytes: number; media_type: string; storage_backend: string; lock_mode: string | null; created_by: string; created_at: number }
export interface ArtifactRow { artifact_id: string; name: string; kind: string; campaign_id: string | null; created_at: number; status: string; retain_until: number | null }
export interface Artifact {
  artifact_id: string; name: string; kind: string; campaign_id: string | null; created_by: string; created_at: number; versions: ArtifactVersion[];
  state: { status: string; retain_until: number | null; deletion_requested_at: number | null; deleted_at: number | null };
  links: { entity_kind: string; entity_id: string }[]; legal_holds: { hold_id: string; reason: string; placed_by: string; placed_at: number }[];
}
export interface CustodyEvent { seq: number; event_id: string; artifact_id: string | null; version: number | null; action: string; actor: string; occurred_at: number; correlation_id: string; sha256: string | null; prev_hash: string | null; entry_hash: string; detail: Record<string, any> }
export interface CustodyTrail { integrity: ChainCheck; count: number; events: CustodyEvent[] }
export interface IntegrityRun { run_id: string; status: string; checked: number; failed: number; detail: any[]; started_at: number; finished_at: number | null; created_by: string }
export interface StorageStatus { backend: string; immutability_enforced: boolean; mode: string | null; note?: string; bucket?: string }
export interface Manifest { manifest_id: string; campaign_id: string | null; body_sha256: string; key_id: string; created_by: string; created_at: number }

export interface AgentRow {
  agent_id: string; name: string; status: string; hostname: string | null; platform: string | null; version: string | null; created_by: string; created_at: number; enrolled_at: number | null;
  revoked_at: number | null; revoke_reason: string | null; health: { state: string; last_seen: number | null; cert_days_left: number | null; cert_expiring: boolean; cert_expired: boolean };
  certificate: { serial: string; fingerprint: string; not_after: number } | null;
}
export interface AgentDetail extends Omit<AgentRow, 'certificate'> {
  last_report: Record<string, any> | null;
  certificates: { serial: string; fingerprint: string; not_before: number; not_after: number; status: string; revoked_at: number | null; revoke_reason: string | null; issued_by: string }[];
  sessions: { session_id: string; started_at: number; last_seen: number; remote_addr: string | null; agent_version: string | null; ended_at: number | null; end_reason: string | null }[];
  events: { event_id: string; action: string; actor: string; detail: Record<string, any>; occurred_at: number }[];
}
export interface IdpPolicy { policy_id: string; require_mfa: boolean; mfa_amr: string[]; mfa_acr: string[]; groups_claim: string; allow_admin_mapping: boolean; updated_by?: string; updated_at?: number }
export interface GroupMap { map_id: string; idp_group: string; platform_role: string; workspace_id: string | null; workspace_role: string | null; updated_by: string; updated_at: number }
export interface IdpCapabilities { oidc: { supported: boolean; configured: boolean; note: string }; saml: { supported: boolean; configured: boolean; single_logout: boolean; note: string; tested_with: string }; sso: { supported: boolean; via: string }; mfa: { mode: string; supported: boolean }; group_mapping: boolean; session_revocation: boolean }

export const campaignsApi = {
  list: (ws: string, status?: string) => apiClient.get<{ items: CampaignSummary[] }>(B, w(ws, { status })),
  get: (ws: string, id: string) => apiClient.get<Campaign>(`${B}/${id}`, w(ws)),
  create: (ws: string, body: { name: string; objectives: string[]; description?: string; starts_at?: number; expires_at: number }) => apiClient.post<Campaign>(B, body, w(ws)),
  changeScope: (ws: string, id: string, add: { kind: string; target_type: string; value: string }[], remove: string[], justification?: string) => apiClient.post<any>(`${B}/${id}/scope`, { add, remove, justification }, w(ws)),
  checkScope: (ws: string, id: string, target: string) => apiClient.post<{ target: string; in_scope: boolean; reason: string; campaign_status: string }>(`${B}/${id}/scope/check`, { target }, w(ws)),
  proposeRoe: (ws: string, id: string, rules: Record<string, any>) => apiClient.post<any>(`${B}/${id}/roe`, { rules }, w(ws)),
  addMember: (ws: string, id: string, user_id: string, op_role: string) => apiClient.post(`${B}/${id}/members`, { user_id, op_role }, w(ws)),
  removeMember: (ws: string, id: string, user_id: string) => apiClient.delete(`${B}/${id}/members/${encodeURIComponent(user_id)}`, w(ws)),
  requestActivation: (ws: string, id: string) => apiClient.post<any>(`${B}/${id}/request-activation`, {}, w(ws)),
  activate: (ws: string, id: string) => apiClient.post<Campaign>(`${B}/${id}/activate`, {}, w(ws)),
  suspend: (ws: string, id: string, reason: string) => apiClient.post<Campaign>(`${B}/${id}/suspend`, { reason }, w(ws)),
  requestResume: (ws: string, id: string, reason: string) => apiClient.post<any>(`${B}/${id}/request-resume`, { reason }, w(ws)),
  requestExtension: (ws: string, id: string, expires_at: number, justification: string) => apiClient.post<any>(`${B}/${id}/request-extension`, { expires_at, justification }, w(ws)),
  complete: (ws: string, id: string) => apiClient.post<Campaign>(`${B}/${id}/complete`, {}, w(ws)),
  cancel: (ws: string, id: string, reason: string) => apiClient.post<Campaign>(`${B}/${id}/cancel`, { reason }, w(ws)),
  vote: (ws: string, approvalId: string, decision: 'approve' | 'reject', comment?: string) => apiClient.post<Approval>(`${B}/approvals/${approvalId}/vote`, { decision, comment }, w(ws)),
  recordEvent: (ws: string, id: string, type: string, payload: Record<string, any>) => apiClient.post(`${B}/${id}/events`, { type, payload }, w(ws)),
  linkFinding: (ws: string, id: string, findingId: string) => apiClient.post(`${B}/${id}/findings/${encodeURIComponent(findingId)}`, {}, w(ws)),
  auditTrail: (ws: string, id: string, filters?: Q) => apiClient.get<AuditTrail>(`${B}/${id}/audit-trail`, w(ws, filters)),
  replay: (ws: string, id: string, untilSeq?: number) => apiClient.get<Replay>(`${B}/${id}/replay`, w(ws, { until_seq: untilSeq })),
  snapshot: (ws: string, id: string, p: { seq?: number; at?: number }) => apiClient.get<Pick<Replay, 'campaign_id' | 'as_of_seq' | 'events_total' | 'events_replayed' | 'state' | 'state_digest' | 'integrity' | 'deterministic'>>(`${B}/${id}/snapshot`, w(ws, p)),
  compare: (ws: string, id: string, a: number, b: number) => apiClient.get<Compare>(`${B}/${id}/compare`, w(ws, { seq_a: a, seq_b: b })),
  report: (ws: string, id: string) => apiClient.get<Record<string, any>>(`${B}/${id}/report`, w(ws, { format: 'json' })),
  reportPdf: (ws: string, id: string) => apiClient.get<Blob>(`${B}/${id}/report`, { ...w(ws, { format: 'pdf' }), responseType: 'blob' }),
  reportHistory: (ws: string, id: string) => apiClient.get<{ items: { report_id: string; digest_sha256: string; generated_by: string; generated_at: number }[]; total: number }>(`${B}/${id}/reports`, w(ws)),
  storedReport: (ws: string, id: string, reportId: string) => apiClient.get<Record<string, any>>(`${B}/${id}/reports/${reportId}`, w(ws, { format: 'json' })),
  storedReportPdf: (ws: string, id: string, reportId: string) => apiClient.get<Blob>(`${B}/${id}/reports/${reportId}`, { ...w(ws, { format: 'pdf' }), responseType: 'blob' }),

  artifacts: (ws: string, p?: Q) => apiClient.get<{ items: ArtifactRow[] }>(`${B}/evidence`, w(ws, p)),
  artifact: (ws: string, id: string) => apiClient.get<Artifact>(`${B}/evidence/${id}`, w(ws)),
  addVersion: (ws: string, id: string, file: File) => { const f = new FormData(); f.append('file', file); return apiClient.post<Artifact>(`${B}/evidence/${id}/versions`, f, { ...w(ws), headers: { 'Content-Type': 'multipart/form-data' }, timeout: 120000 }); },
  linkArtifact: (ws: string, id: string, entity_kind: 'finding' | 'campaign', entity_id: string) => apiClient.post<Artifact>(`${B}/evidence/${id}/links`, { entity_kind, entity_id }, w(ws)),
  upload: (ws: string, form: FormData) => apiClient.post<Artifact>(`${B}/evidence/upload`, form, { ...w(ws), headers: { 'Content-Type': 'multipart/form-data' }, timeout: 120000 }),
  download: (ws: string, id: string, version?: number) => apiClient.get<Blob>(`${B}/evidence/${id}/content`, { ...w(ws, { version }), responseType: 'blob' }),
  verify: (ws: string, id: string) => apiClient.post<{ status: string; versions: { version: number; ok: boolean; reason: string | null }[] }>(`${B}/evidence/${id}/verify`, {}, w(ws)),
  transfer: (ws: string, id: string, to_party: string, reason: string) => apiClient.post(`${B}/evidence/${id}/transfer`, { to_party, reason }, w(ws)),
  setRetention: (ws: string, id: string, retain_until: number, reason: string) => apiClient.post<Artifact>(`${B}/evidence/${id}/retention`, { retain_until, reason }, w(ws)),
  requestDelete: (ws: string, id: string, reason: string) => apiClient.post<{ outcome: string; reason?: string }>(`${B}/evidence/${id}/delete-request`, { reason }, w(ws)),
  placeHold: (ws: string, reason: string, artifact_id?: string, campaign_id?: string) => apiClient.post(`${B}/legal-holds`, { reason, artifact_id, campaign_id }, w(ws)),
  releaseHold: (ws: string, id: string) => apiClient.post(`${B}/legal-holds/${id}/release`, {}, w(ws)),
  custody: (ws: string, artifactId?: string) => apiClient.get<CustodyTrail>(`${B}/custody/trail`, w(ws, { artifact_id: artifactId })),
  custodyExport: (ws: string, artifactId?: string) => apiClient.get<Blob>(`${B}/custody/export`, { ...w(ws, { artifact_id: artifactId }), responseType: 'blob' }),
  exportBundle: (ws: string, body: { campaign_id?: string; artifact_ids?: string[]; include_content: boolean }) => apiClient.post<Blob>(`${B}/evidence/export`, body, { ...w(ws), responseType: 'blob' }),
  verifyBundle: (file: File) => { const f = new FormData(); f.append('file', file); return apiClient.post<{ valid: boolean; signature_valid: boolean; blobs_ok: boolean; custody_ok: boolean; problems: string[]; key_source: string }>(`${B}/evidence/verify-bundle`, f, { headers: { 'Content-Type': 'multipart/form-data' } }); },
  manifests: (ws: string) => apiClient.get<{ items: Manifest[] }>(`${B}/evidence-manifests`, w(ws)),
  runIntegrity: (ws: string) => apiClient.post<{ run_id: string; status: string; checked: number; failed: number; problems: any[] }>(`${B}/integrity/run`, {}, w(ws)),
  integrityRuns: (ws: string) => apiClient.get<{ items: IntegrityRun[] }>(`${B}/integrity/runs`, w(ws)),
  storage: () => apiClient.get<StorageStatus>(`${B}/storage/status`),

  agents: (ws: string) => apiClient.get<{ items: AgentRow[] }>(`${B}/agents`, w(ws)),
  agent: (ws: string, id: string) => apiClient.get<AgentDetail>(`${B}/agents/${id}`, w(ws)),
  createAgent: (ws: string, name: string, ttl_seconds: number) => apiClient.post<{ agent_id: string; name: string; enrollment_token: string; token_expires_at: number }>(`${B}/agents`, { name, ttl_seconds }, w(ws)),
  renewalToken: (ws: string, id: string) => apiClient.post<{ enrollment_token: string; token_expires_at: number }>(`${B}/agents/${id}/renewal-token`, {}, w(ws)),
  revokeAgent: (ws: string, id: string, reason: string) => apiClient.post(`${B}/agents/${id}/revoke`, { reason }, w(ws)),
  revokeCert: (ws: string, serial: string, reason: string) => apiClient.post(`${B}/agents/certificates/${serial}/revoke`, { reason }, w(ws)),
  revocationList: (ws: string) => apiClient.get<{ items: { serial: string; agent_id: string; fingerprint: string; revoked_at: number; revoke_reason: string }[] }>(`${B}/agents/revocation-list`, w(ws)),
  agentCa: () => apiClient.get<{ ca_pem: string }>(`${B}/agents/ca`),

  idpCapabilities: () => apiClient.get<IdpCapabilities>(`${B}/identity/capabilities`),
  idpPolicy: () => apiClient.get<{ policy: IdpPolicy; group_maps: GroupMap[] }>(`${B}/identity/policy`),
  setIdpPolicy: (p: { require_mfa: boolean; mfa_amr?: string[]; mfa_acr?: string[]; groups_claim: string; allow_admin_mapping: boolean }) => apiClient.put<IdpPolicy>(`${B}/identity/policy`, p),
  setGroupMap: (m: { idp_group: string; platform_role: string; workspace_id?: string; workspace_role?: string }) => apiClient.put(`${B}/identity/group-maps`, m),
  deleteGroupMap: (idp_group: string) => apiClient.delete(`${B}/identity/group-maps`, { params: { idp_group } }),
  revokeSessions: (user_id: string, reason: string) => apiClient.post<{ user_id: string; refresh_tokens_deleted: number }>(`${B}/identity/users/${encodeURIComponent(user_id)}/revoke-sessions`, { reason }),
};

export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
