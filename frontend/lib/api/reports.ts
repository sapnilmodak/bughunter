import { apiClient } from './client';
import { getApiBaseUrl } from './runtime';

/** GET /reports/compliance-packs - siorf/reporting/compliance_packs.py:list_compliance_packs */
export interface CompliancePackControlSummary {
  id: string;
  title: string;
  language: string;
}

export interface CompliancePackSummary {
  id: string;
  name: string;
  version: string;
  description: string;
  control_count: number;
  controls: CompliancePackControlSummary[];
}

/** GET /reports/compliance-packs/{pack_id}: the full pack incl. mapping rules. */
export interface CompliancePackControl extends CompliancePackControlSummary {
  /** Finding categories that map to this control; "*" matches every category. */
  categories: string[];
  min_severity: 'info' | 'low' | 'medium' | 'high' | 'critical' | string;
}

export interface CompliancePack {
  id: string;
  name: string;
  version: string;
  description: string;
  controls: CompliancePackControl[];
}

export interface ReportTemplateSummary {
  template_id: string;
  name: string;
  description?: string | null;
  format: string;
  created_at: number;
  /** Owner or system:admin: may edit and delete. */
  can_manage?: boolean;
}

export interface ReportTemplate extends ReportTemplateSummary {
  template_config: Record<string, unknown>;
  updated_at: number;
}

export interface ReportTemplateInput {
  name: string;
  description?: string;
  format: string;
  template_config: Record<string, unknown>;
}

export interface ReportSchedule {
  schedule_id: string;
  scan_id?: string | null;
  template_id?: string | null;
  schedule: string;
  format: string;
  enabled: number | boolean;
  created_at: number;
  /** False for schedules without a recorded owner; those never run. */
  runnable?: boolean;
  next_run?: number | null;
  last_run?: number | null;
  last_status?: 'completed' | 'denied' | 'failed' | null;
  last_error?: string | null;
}

export interface ReportScheduleList {
  schedules: ReportSchedule[];
  /** False while the server's schedule loop is off: nothing runs until it is enabled. */
  executor_enabled: boolean;
}

export interface ReportRun {
  run_id: string;
  scan_id: string;
  format: string;
  status: 'completed' | 'denied' | 'failed';
  error?: string | null;
  created_at: number;
}

export interface MappedControl {
  pack_id: string;
  control_id: string;
  pack_name?: string;
  control_title?: string;
}

export interface ComplianceMapping {
  findings_mapped: { finding_id?: string | null; title?: string | null; controls: MappedControl[] }[];
  control_hit_counts: Record<string, number>;
}

export const reportsApi = {
  async listCompliancePacks(): Promise<{ packs: CompliancePackSummary[]; count: number }> {
    return apiClient.get('/reports/compliance-packs');
  },

  async getCompliancePack(packId: string): Promise<CompliancePack> {
    return apiClient.get<CompliancePack>(`/reports/compliance-packs/${encodeURIComponent(packId)}`);
  },

  async generateReport(scanId: string, format: string, templateId?: string): Promise<any> {
    const response = await apiClient.post<any>(`/scans/${scanId}/reports`, { format, template_id: templateId });
    if (response?.download_url && typeof window !== 'undefined' && response.download_url.startsWith('/')) {
      response.download_url = `${getApiBaseUrl()}${response.download_url.replace(/^\/api\/v1/, '')}`;
    }
    return response;
  },

  async getReport(reportId: string): Promise<any> {
    return apiClient.get(`/reports/${reportId}`);
  },

  async downloadReport(reportId: string, format: string = 'pdf'): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/reports/${reportId}/download`, {
      params: { format },
      responseType: 'blob',
    });
    return response.data;
  },

  async listTemplates(): Promise<ReportTemplateSummary[]> {
    const response = await apiClient.get<{ templates?: ReportTemplateSummary[] }>('/reports/templates');
    if (!Array.isArray(response?.templates)) throw new Error('Unexpected response from /reports/templates');
    return response.templates;
  },

  async getTemplate(templateId: string): Promise<ReportTemplate> {
    return apiClient.get<ReportTemplate>(`/reports/templates/${encodeURIComponent(templateId)}`);
  },

  async createTemplate(data: ReportTemplateInput): Promise<{ template_id: string }> {
    return apiClient.post('/reports/templates', data);
  },

  async updateTemplate(templateId: string, data: ReportTemplateInput): Promise<unknown> {
    return apiClient.put(`/reports/templates/${encodeURIComponent(templateId)}`, data);
  },

  async deleteTemplate(templateId: string): Promise<unknown> {
    return apiClient.delete(`/reports/templates/${encodeURIComponent(templateId)}`);
  },

  async listSchedules(): Promise<ReportScheduleList> {
    const response = await apiClient.get<Partial<ReportScheduleList>>('/reports/schedules');
    if (!Array.isArray(response?.schedules)) throw new Error('Unexpected response from /reports/schedules');
    return { schedules: response.schedules, executor_enabled: Boolean(response.executor_enabled) };
  },

  async listScheduleRuns(scheduleId: string): Promise<ReportRun[]> {
    const response = await apiClient.get<{ runs?: ReportRun[] }>(`/reports/schedules/${encodeURIComponent(scheduleId)}/runs`);
    if (!Array.isArray(response?.runs)) throw new Error('Unexpected response from the schedule runs route');
    return response.runs;
  },

  async downloadRun(runId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/reports/runs/${encodeURIComponent(runId)}/download`, {
      responseType: 'blob',
    });
    return response.data;
  },

  async createSchedule(data: {
    scan_id: string;
    template_id?: string;
    schedule: string;
    format: string;
  }): Promise<{ schedule_id: string }> {
    return apiClient.post('/reports/schedules', data);
  },

  async deleteSchedule(scheduleId: string): Promise<unknown> {
    return apiClient.delete(`/reports/schedules/${encodeURIComponent(scheduleId)}`);
  },

  async mapCompliance(findings: Record<string, unknown>[], packIds: string[]): Promise<ComplianceMapping> {
    return apiClient.post<ComplianceMapping>('/reports/compliance-packs/map', {
      findings,
      pack_ids: packIds.length ? packIds : undefined,
    });
  },
};
