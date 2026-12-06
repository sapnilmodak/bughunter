import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Integration {
  integration_id: string;
  name: string;
  type: string;
  config?: Record<string, any>;
  enabled: boolean;
  created_at: number;
  updated_at: number;
  /** jira/slack only: whether an inbound-webhook secret is stored. Never the secret itself. */
  inbound_ready?: boolean | null;
}

/** Returned by create(): the Jira secret is generated server-side and shown exactly once. */
export interface IntegrationCreated extends Integration {
  generated_webhook_secret?: string | null;
  warnings?: string[];
}

export interface IntegrationCreate {
  name: string;
  type: string;
  config: Record<string, any>;
  enabled?: boolean;
}

export interface IntegrationUpdate {
  name?: string;
  config?: Record<string, any>;
  enabled?: boolean;
}

export interface JiraCreateIssueRequest {
  scan_id?: string;
  finding_index?: number;
  finding_id?: string;
  issue_data: {
    /** Finding fields the ticket body is built from (vulnerability, endpoint, severity, confidence, method, parameter, payload, evidence). */
    finding?: Record<string, unknown>;
    /** Jira issue type, defaults to "Bug" server-side. */
    issue_type?: string;
    /** Used only when no `finding` is supplied. */
    summary?: string;
    description?: string;
    severity?: string;
    endpoint?: string;
  };
}

export interface JiraCreateIssueResponse {
  status: string;
  issue_key: string;
  issue_id?: string | null;
  issue_url?: string | null;
  link_id?: string;
  finding_fingerprint?: string;
  message?: string;
}

export interface IntegrationLink {
  link_id: string;
  integration_id?: string | null;
  provider: string;
  finding_fingerprint?: string | null;
  scan_id?: string | null;
  finding_index?: number | null;
  external_id: string;
  external_url?: string | null;
  external_status?: string | null;
  sync_direction?: string | null;
  last_synced_at?: number | null;
  created_at?: number | null;
  updated_at?: number | null;
}

export const INTEGRATION_TYPES = ['jira', 'slack', 'email', 'teams', 'discord', 'custom'];

export interface ConnectorInfo {
  type: string;
  handler: string;
  index: number;
}

export interface IntegrationLog {
  log_id: string;
  level: string;
  message: string | null;
  created_at: number;
}

export interface JiraIssue {
  issue_key: string;
  issue_id?: string | null;
  summary?: string | null;
  status?: string | null;
  created_at?: number | null;
}

/** Every route that touches a stored integration requires the workspace it belongs to. */
const scoped = (workspaceId: string, params: Record<string, unknown> = {}) => ({
  params: { ...params, workspace_id: workspaceId },
});

export const integrationsApi = {
  async catalog(): Promise<ConnectorInfo[]> {
    const data = await apiClient.get<{ connectors?: ConnectorInfo[] }>('/integrations/connectors/catalog');
    return asArray<ConnectorInfo>(data, 'connectors');
  },

  async list(workspaceId: string): Promise<Integration[]> {
    const data = await apiClient.get<{ integrations?: Integration[]; count?: number } | Integration[]>(
      '/integrations',
      scoped(workspaceId)
    );
    return asArray<Integration>(data, 'integrations');
  },

  async get(workspaceId: string, integrationId: string): Promise<Integration> {
    return apiClient.get<Integration>(`/integrations/${integrationId}`, scoped(workspaceId));
  },

  async create(workspaceId: string, data: IntegrationCreate): Promise<IntegrationCreated> {
    const res = await apiClient.post<{
      integration?: Integration;
      integration_id?: string;
      generated_webhook_secret?: string | null;
      warnings?: string[];
    }>('/integrations', data, scoped(workspaceId));
    const base = res?.integration
      ? (res.integration as Integration)
      : ({ ...(data as Integration), integration_id: res.integration_id || '' } as Integration);
    return { ...base, generated_webhook_secret: res?.generated_webhook_secret, warnings: res?.warnings ?? [] };
  },

  /** Jira only. Returns the new secret once; the previous one stops working immediately. */
  async rotateWebhookSecret(workspaceId: string, integrationId: string): Promise<{ webhook_secret: string; usage: string }> {
    return apiClient.post(`/integrations/${integrationId}/webhook-secret/rotate`, {}, scoped(workspaceId));
  },

  async update(workspaceId: string, integrationId: string, data: IntegrationUpdate): Promise<void> {
    await apiClient.put(`/integrations/${integrationId}`, data, scoped(workspaceId));
  },

  async delete(workspaceId: string, integrationId: string): Promise<void> {
    await apiClient.delete(`/integrations/${integrationId}`, scoped(workspaceId));
  },

  async test(workspaceId: string, integrationId: string): Promise<{ success: boolean; message: string }> {
    return apiClient.post(`/integrations/${integrationId}/test`, {}, scoped(workspaceId));
  },

  async logs(workspaceId: string, integrationId: string): Promise<IntegrationLog[]> {
    const data = await apiClient.get<{ logs?: IntegrationLog[] }>(
      `/integrations/${integrationId}/logs`,
      scoped(workspaceId, { limit: 100 })
    );
    return asArray<IntegrationLog>(data, 'logs');
  },

  async listLinks(
    workspaceId: string,
    params?: { provider?: string; finding_fingerprint?: string }
  ): Promise<IntegrationLink[]> {
    const data = await apiClient.get<{ links?: IntegrationLink[] }>('/integrations/links', scoped(workspaceId, params));
    return data?.links ?? [];
  },

  async jiraIssues(workspaceId: string): Promise<JiraIssue[]> {
    const data = await apiClient.get<{ issues?: JiraIssue[] }>('/integrations/jira/issues', scoped(workspaceId, { limit: 100 }));
    return asArray<JiraIssue>(data, 'issues');
  },

  /**
   * POST /integrations/jira/create-issue (siorf/api/routers/integrations.py).
   * Needs an enabled Jira integration in the workspace; 404 when none is configured.
   */
  async createJiraIssue(workspaceId: string, data: JiraCreateIssueRequest): Promise<JiraCreateIssueResponse> {
    return apiClient.post<JiraCreateIssueResponse>('/integrations/jira/create-issue', data, scoped(workspaceId));
  },

  async sendSlack(workspaceId: string, body: { message: string; channel?: string }): Promise<{ message: string; channel?: string | null }> {
    return apiClient.post('/integrations/slack/send', body, scoped(workspaceId));
  },

  webhookUrls(apiBase?: string): { jira: string; slack: string } {
    const base = (apiBase || process.env.NEXT_PUBLIC_API_URL || '').replace(/\/$/, '');
    return {
      jira: `${base}/api/v1/integrations/webhooks/jira`,
      slack: `${base}/api/v1/integrations/webhooks/slack`,
    };
  },
};
