import { apiClient } from './client';
import type { SaaSIntake } from './saas-intake';
import { asArray } from '@/lib/utils/asArray';
import { tenantConfig } from './tenant';

export type DiscoverySourceType = 'url_recon' | 'codebase_zip';
export type DiscoveryConfidence = 'high' | 'medium' | 'low';
export type DiscoveryStatus = 'running' | 'completed' | 'failed';

export interface DiscoveryEvidence {
  file?: string;
  line?: number;
  snippet?: string;
}

export interface DiscoveryFieldCandidate {
  suggested: unknown;
  new_items?: string[];
  confidence: DiscoveryConfidence;
  source: string;
  evidence?: DiscoveryEvidence[];
  caveat?: string;
}

export interface DiscoveryCandidate {
  fields: Record<string, DiscoveryFieldCandidate>;
  unmapped_notes: string[];
}

export interface DiscoveryJob {
  job_id: string;
  intake_id: string | null;
  source_type: DiscoverySourceType;
  source_ref: string | null;
  status: DiscoveryStatus;
  candidate: DiscoveryCandidate;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  applied: boolean;
  applied_at?: number | null;
  applied_by?: string | null;
  recon_scan_id?: string | null;
  created_by?: string | null;
  created_at: number;
  updated_at: number;
}

export interface DiscoveryJobProgress {
  job_id: string;
  source_type: DiscoverySourceType;
  status: DiscoveryStatus;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_at: number;
  updated_at: number;
}

export interface DiscoveryApplyResult {
  intake: SaaSIntake;
  apply_summary: { applied_fields: string[]; skipped_fields: string[] };
}

export interface TargetNotAuthorizedError {
  error: 'target_not_authorized';
  target: string;
  message: string;
}

export const saasIntakeDiscoveryApi = {
  async startUrlDiscovery(
    target: string,
    intakeId?: string,
    deepScan?: boolean
  ): Promise<{ job_id: string; status: string; message: string }> {
    return apiClient.post('/saas-intake-discovery/url', {
      target,
      intake_id: intakeId,
      deep_scan: deepScan ?? false,
    }, tenantConfig());
  },

  async startZipDiscovery(
    file: File,
    intakeId?: string
  ): Promise<{ job_id: string; status: string; message: string }> {
    const formData = new FormData();
    formData.append('file', file);
    if (intakeId) formData.append('intake_id', intakeId);
    const response = await apiClient.getInstance().post('/saas-intake-discovery/zip', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 10 * 60 * 1000,
      params: tenantConfig().params,
    });
    return response.data;
  },

  async get(jobId: string): Promise<DiscoveryJob> {
    return apiClient.get<DiscoveryJob>(`/saas-intake-discovery/${jobId}`, tenantConfig());
  },

  async getProgress(jobId: string): Promise<DiscoveryJobProgress> {
    return apiClient.get<DiscoveryJobProgress>(`/saas-intake-discovery/${jobId}/progress`, tenantConfig());
  },

  async listForIntake(intakeId: string): Promise<DiscoveryJob[]> {
    return apiClient.get<DiscoveryJob[]>(`/saas-intake-discovery/intake/${intakeId}`, tenantConfig()).then((res) => asArray<DiscoveryJob>(res));
  },

  async apply(
    jobId: string,
    intakeId: string,
    acceptedFields: Record<string, boolean>
  ): Promise<DiscoveryApplyResult> {
    return apiClient.post(`/saas-intake-discovery/${jobId}/apply`, {
      intake_id: intakeId,
      accepted_fields: acceptedFields,
    }, tenantConfig());
  },

  async delete(jobId: string): Promise<{ status: string; job_id: string }> {
    return apiClient.delete(`/saas-intake-discovery/${jobId}`, tenantConfig());
  },
};
