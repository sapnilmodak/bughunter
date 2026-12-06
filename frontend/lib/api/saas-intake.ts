import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';
import { tenantConfig } from './tenant';

export interface TenantRole {
  name: string;
  account_label?: string;
  permissions: string[];
  auth_profile_id?: string | null;
}

export interface EnvironmentScope {
  name: string;
  base_url?: string;
  data_sensitivity?: string;
  owner?: string;
}

export interface TenantScope {
  name: string;
  tenant_id?: string;
  plan?: string;
  data_region?: string;
}

export interface DataAsset {
  name: string;
  classification?: string;
  location?: string;
  owner?: string;
}

export interface ThirdPartyIntegration {
  name: string;
  type?: string;
  auth_type?: string;
  callback_urls?: string;
}

export interface TrustBoundary {
  name: string;
  source?: string;
  destination?: string;
  controls?: string;
}

export interface AuthMethods {
  password: boolean;
  oauth2: boolean;
  saml_sso: boolean;
  oidc: boolean;
  magic_link: boolean;
  mfa: boolean;
  providers: string[];
  notes?: string;
}
export interface SaaSTechStack {
  languages: string[]; frameworks: string[]; cloud_providers: string[];
  deployment_models: string[]; api_styles: string[]; database_engines: string[];
  messaging: string[]; storage: string[]; ci_cd_tools: string[];
}

export interface TestingBoundaries {
  in_scope: string[];
  out_of_scope: string[];
  allowed_test_types: string[];
  blocked_test_types: string[];
  safe_words: string[];
  contact?: string;
}

export interface RateLimits {
  max_requests_per_second: number;
  max_concurrency: number;
  test_window?: string;
  notes?: string;
}

export interface ApprovalGates {
  written_authorization: boolean;
  production_testing_allowed: boolean;
  manual_poc_required: boolean;
  destructive_testing_allowed: boolean;
  approval_ticket?: string;
  approvers: string[];
}

export interface EvidenceRequirements {
  request_response: boolean;
  screenshots: boolean;
  role_matrix: boolean;
  audit_log_correlation: boolean;
  manual_reproduction_steps: boolean;
  required_fields: string[];
}

export interface SaaSIntake {
  id: string;
  name: string;
  status: 'draft' | 'ready' | 'active' | 'paused' | 'completed';
  domains: string[];
  subdomains: string[];
  api_endpoints: string[];
  mobile_api_endpoints: string[];
  cloud_assets: string[];
  tech_stack: SaaSTechStack;
  environments: EnvironmentScope[];
  tenants: TenantScope[];
  data_assets: DataAsset[];
  third_party_integrations: ThirdPartyIntegration[];
  trust_boundaries: TrustBoundary[];
  tenant_roles: TenantRole[];
  auth_methods: AuthMethods;
  testing_boundaries: TestingBoundaries;
  rate_limits: RateLimits;
  approval_gates: ApprovalGates;
  evidence_requirements: EvidenceRequirements;
  notes?: string;
  readiness: {
    ready_for_authenticated_recon: boolean;
    completion_percent: number;
    missing_sections: string[];
    checks: Record<string, boolean>;
  };
  next_workflow: Array<{
    phase: string;
    status: string;
    requires: string[];
  }>;
  created_at: number;
  updated_at: number;
}

export type SaaSIntakeCreate = Omit<SaaSIntake, 'id' | 'readiness' | 'next_workflow' | 'created_at' | 'updated_at'>;

export const saasIntakeApi = {
  async list(params?: { limit?: number; offset?: number }): Promise<SaaSIntake[]> {
    return apiClient.get<SaaSIntake[]>('/saas-intake', tenantConfig({ params })).then((res) => asArray<SaaSIntake>(res));
  },

  async create(data: SaaSIntakeCreate): Promise<SaaSIntake> {
    return apiClient.post<SaaSIntake>('/saas-intake', data, tenantConfig());
  },

  async update(id: string, data: SaaSIntakeCreate): Promise<SaaSIntake> {
    return apiClient.put<SaaSIntake>(`/saas-intake/${id}`, data, tenantConfig());
  },

  async delete(id: string): Promise<{ status: string; intake_id: string }> {
    return apiClient.delete(`/saas-intake/${id}`, tenantConfig());
  },
};
