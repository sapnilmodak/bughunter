import { apiClient } from './client';

export const CREDENTIAL_TYPES = ['password', 'api_key', 'access_token', 'session_cookie', 'private_key', 'connection_string', 'other'] as const;
export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
export const STATUSES = ['new', 'triaging', 'owner_notified', 'rotated', 'closed', 'false_positive'] as const;
/** Statuses the server only accepts together with a note. */
export const NOTE_REQUIRED: readonly string[] = ['rotated', 'closed', 'false_positive'];

export interface Incident {
  incident_id: string;
  credential_type: string;
  masked_secret: string;
  masked_identifier: string | null;
  service: string | null;
  source: string;
  source_url: string | null;
  severity: string;
  status: string;
  occurrence_count: number;
  retention_days: number;
  created_by: string;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
}

export interface IncidentList {
  items: Incident[];
  total: number;
  counts_by_status: Record<string, number>;
  can: { submit: boolean; delete: boolean };
  fingerprinting_available: boolean;
}

export interface IncidentDetail {
  incident: Incident;
  events: { actor: string; action: string; created_at: number; detail: Record<string, string | number> }[];
  allowed_transitions: string[];
  same_secret_incidents: number;
}

export interface Submission {
  source: string;
  source_url?: string;
  service?: string;
  severity: string;
  retention_days: number;
  credentials: { type: string; identifier?: string; secret: string }[];
}

export interface SubmissionResult {
  created: number;
  duplicates: number;
  results: { incident_id: string; masked_secret: string; masked_identifier: string; status: string; duplicate: boolean }[];
}

const base = '/leaked-credentials/incidents';
const scope = (ws: string) => `workspace_id=${encodeURIComponent(ws)}`;
const one = (ws: string, id: string, suffix = '') => `${base}/${encodeURIComponent(id)}${suffix}?${scope(ws)}`;

export const leakedCredentialsApi = {
  async list(ws: string, opts: { status?: string; q?: string; limit: number; offset: number }): Promise<IncidentList> {
    const params = new URLSearchParams({ workspace_id: ws, limit: String(opts.limit), offset: String(opts.offset) });
    if (opts.status) params.set('status', opts.status);
    if (opts.q) params.set('q', opts.q);
    return apiClient.get<IncidentList>(`${base}?${params.toString()}`);
  },

  /** The raw secrets leave the browser once; the server stores only a mask and a keyed fingerprint. */
  async submit(ws: string, body: Submission): Promise<SubmissionResult> {
    return apiClient.post(`${base}?${scope(ws)}`, body);
  },

  async get(ws: string, id: string): Promise<IncidentDetail> {
    return apiClient.get<IncidentDetail>(one(ws, id));
  },

  async setStatus(ws: string, id: string, status: string, note: string): Promise<IncidentDetail> {
    return apiClient.patch(one(ws, id, '/status'), { status, note });
  },

  async setRetention(ws: string, id: string, retentionDays: number): Promise<IncidentDetail> {
    return apiClient.patch(one(ws, id, '/retention'), { retention_days: retentionDays });
  },

  async remove(ws: string, id: string): Promise<void> {
    return apiClient.delete(one(ws, id));
  },

  async report(ws: string, id: string): Promise<{ markdown: string }> {
    return apiClient.get(one(ws, id, '/report'));
  },
};
