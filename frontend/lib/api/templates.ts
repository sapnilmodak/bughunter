import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface Template {
  template_id: string;
  user_id: string;
  name: string;
  description?: string;
  config: Record<string, any>;
  created_at: number;
  updated_at: number;
}

export interface TemplateCreate {
  name: string;
  description?: string;
  config: Record<string, any>;
}

export interface TemplateUpdate {
  name?: string;
  description?: string;
  config?: Record<string, any>;
}

export interface TemplateScanCreated {
  job_id: string;
  target: string;
  state: string;
  created_at: number;
}

export const templatesApi = {
  /**
   * List templates
   */
  async list(): Promise<Template[]> {
    return apiClient.get<Template[]>('/templates').then((res) => asArray<Template>(res));
  },

  /**
   * Get template by ID
   */
  async get(templateId: string): Promise<Template> {
    return apiClient.get<Template>(`/templates/${templateId}`);
  },

  /**
   * Create template
   */
  async create(data: TemplateCreate): Promise<Template> {
    return apiClient.post<Template>('/templates', data);
  },

  /**
   * Update template
   */
  async update(templateId: string, data: TemplateUpdate): Promise<Template> {
    return apiClient.put<Template>(`/templates/${templateId}`, data);
  },

  /**
   * Delete template
   */
  async delete(templateId: string): Promise<void> {
    return apiClient.delete(`/templates/${templateId}`);
  },

  /**
   * Create and start a scan from a template (POST /scans/from-template/{id}).
   * The request body is the flat variables map itself, e.g. { target: 'https://example.com' };
   * `{name}` placeholders in the template config are substituted with it.
   */
  async runScan(
    templateId: string,
    variables: Record<string, string>,
    campaign?: { workspaceId: string; campaignId: string } | null
  ): Promise<TemplateScanCreated> {
    return apiClient.post<TemplateScanCreated>(
      `/scans/from-template/${encodeURIComponent(templateId)}`,
      campaign ? { ...variables, campaign_id: campaign.campaignId } : variables,
      campaign ? { headers: { 'X-Workspace-Id': campaign.workspaceId } } : undefined
    );
  },

  /** @deprecated The old `/templates/{id}/use` route does not exist on the API; use runScan. */
  async use(templateId: string, variables: Record<string, any>): Promise<any> {
    return this.runScan(templateId, variables);
  },
};

