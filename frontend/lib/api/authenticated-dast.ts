import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface AuthenticatedDastProfile {
  id: string;
  name: string;
  login_url: string;
  username_selector: string;
  password_selector: string;
  submit_selector?: string;
  success_indicator?: string;
  username_secret_ref: string;
  password_secret_ref: string;
  target_scope?: string;
  notes?: string;
  created_at?: number;
  updated_at?: number;
}

export interface AuthenticatedDastProfileCreate {
  name: string;
  login_url: string;
  username_selector: string;
  password_selector: string;
  submit_selector?: string;
  success_indicator?: string;
  username_secret_ref: string;
  password_secret_ref: string;
  target_scope?: string;
  notes?: string;
}

export const authenticatedDastApi = {
  async listProfiles(): Promise<AuthenticatedDastProfile[]> {
    return apiClient.get<AuthenticatedDastProfile[]>('/authenticated-dast/profiles').then((res) => asArray<AuthenticatedDastProfile>(res));
  },

  async createProfile(data: AuthenticatedDastProfileCreate): Promise<AuthenticatedDastProfile> {
    return apiClient.post<AuthenticatedDastProfile>('/authenticated-dast/profiles', data);
  },

  async deleteProfile(profileId: string): Promise<{ status: string; profile_id: string }> {
    return apiClient.delete(`/authenticated-dast/profiles/${profileId}`);
  },

  profileReplayUrl(profileId: string): string {
    return `/api/v1/authenticated-dast/profiles/${profileId}/replay-bundle`;
  },

  runReplayUrl(runId: string): string {
    return `/api/v1/authenticated-dast/runs/${runId}/replay-export`;
  },
};
