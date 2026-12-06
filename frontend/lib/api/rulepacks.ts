import { apiClient } from './client';

export interface RulePackStatus {
  enabled: boolean;
  auto_sync: boolean;
  git_urls: string[];
  root_dir: string;
  active_dir: string;
  manifest_path: string;
  active_templates: number;
  latest_sync?: Record<string, any>;
}

export interface RulePackSyncResult {
  enabled: boolean;
  synced_at: string;
  repositories: Array<Record<string, any>>;
  active_dir: string;
  templates: number;
  reason?: string;
}

export interface RulePackTemplate {
  id: string;
  test_id?: string | null;
  name?: string | null;
  description?: string | null;
  family?: string | null;
  subtype?: string | null;
  priority?: string | null;
  tags: string[];
  path: string;
}

export interface RulePackTemplateListResult {
  count: number;
  templates: RulePackTemplate[];
}

export const rulepacksApi = {
  status: () => apiClient.get<RulePackStatus>('/rulepacks/status'),
  sync: (gitUrls: string[] = []) =>
    apiClient.post<RulePackSyncResult>('/rulepacks/sync', {
      git_urls: gitUrls,
      force_enabled: true,
    }),
  listTemplates: (family?: string) =>
    apiClient.get<RulePackTemplateListResult>('/rulepacks/templates', {
      params: family ? { family } : {},
    }),
  getTemplateContent: (id: string) =>
    apiClient.get<{ id: string; content: string }>('/rulepacks/templates/content', {
      params: { id },
    }),
};
