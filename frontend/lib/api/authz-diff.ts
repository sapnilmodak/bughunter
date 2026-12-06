import { apiClient } from './client';
import { AuthzDiffEndpointInput, AuthzDiffRole, AuthzDiffRun, AuthzDiffRunSummary } from '@/types';
import { asArray } from '@/lib/utils/asArray';

export interface AuthzDiffRunRequest {
  target: string;
  scan_id?: string;
  endpoints: AuthzDiffEndpointInput[];
  roles: AuthzDiffRole[];
  similarity_threshold?: number;
  max_endpoints?: number;
}

export const authzDiffApi = {
  run: (body: AuthzDiffRunRequest) => apiClient.post<AuthzDiffRun>('/authz-diff/run', body),
  listRuns: (scanId?: string) =>
    apiClient.get<AuthzDiffRunSummary[]>('/authz-diff/runs', { params: scanId ? { scan_id: scanId } : undefined }).then((res) => asArray<AuthzDiffRunSummary>(res)),
  getRun: (runId: string) => apiClient.get<AuthzDiffRun>(`/authz-diff/runs/${runId}`),
};
