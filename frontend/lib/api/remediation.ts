import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface RemediationFinding {
  vulnerability?: string;
  description?: string;
  cwe?: string;
  line?: number;
  snippet?: string;
  severity?: string;
  id?: string;
}

export interface GenerateFixPRRequest {
  github_owner: string;
  github_repo: string;
  github_token: string;
  file_path: string;
  base_branch?: string;
  finding: RemediationFinding;
  finding_id?: string;
  scan_id?: string;
}

export interface GenerateFixPRResponse {
  attempt_id: string;
  status: 'succeeded';
  explanation: string;
  pr_number: number;
  pr_url: string;
  branch: string;
  finding_id: string;
}

export interface RemediationAttempt {
  attempt_id: string;
  finding_id: string | null;
  scan_id: string | null;
  github_owner: string | null;
  github_repo: string | null;
  file_path: string;
  status: 'succeeded' | 'failed';
  pr_url: string | null;
  pr_number: number | null;
  branch: string | null;
  explanation: string | null;
  error: string | null;
  created_by: string | null;
  created_at: number;
  updated_at: number;
}

export const remediationApi = {
  /**
   * Fetches file_path from GitHub, generates an LLM fix for `finding`, and opens a
   * pull request. github_token is used only for this one request and never stored.
   */
  async generateFixPR(request: GenerateFixPRRequest): Promise<GenerateFixPRResponse> {
    return apiClient.post<GenerateFixPRResponse>('/remediation/generate-pr', request);
  },

  async listAttempts(params?: { finding_id?: string; status?: string; limit?: number; offset?: number }): Promise<RemediationAttempt[]> {
    return apiClient.get<RemediationAttempt[]>('/remediation/attempts', { params }).then((res) => asArray<RemediationAttempt>(res));
  },

  async getAttempt(attemptId: string): Promise<RemediationAttempt> {
    return apiClient.get<RemediationAttempt>(`/remediation/attempts/${attemptId}`);
  },
};
