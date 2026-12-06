import { apiClient } from './client';

/** GET /billing/status - siorf/api/routers/billing.py. */
export interface BillingStatus {
  stripe_configured: boolean;
  /** True when the server refuses scans outside a workspace's module packs and quota. */
  enforcement_enabled?: boolean;
}

/** GET /billing/entitlements/{workspace_id} - siorf/billing/entitlements.py. */
export interface WorkspaceLimits {
  workspace_id: string;
  enforcement_enabled: boolean;
  subscription_status: string | null;
  module_packs: Array<{ pack: string; included: boolean; granted_by_admin: boolean; modules: string[] }>;
  /** null: no quota row yet. A null limit inside it means unlimited. */
  quota: { max_scans: number | null; max_users: number | null } | null;
  /** Scans are counted only while limits are enforced. */
  usage: { scans: number; users: number };
}

/** PUT /billing/entitlements/{workspace_id} body. A null limit is unlimited. */
export interface PlanLimitsUpdate {
  module_packs: string[];
  max_scans: number | null;
  max_users: number | null;
}

/** POST /billing/checkout body (CheckoutRequest). workspace_id is required. */
export interface CheckoutRequest {
  workspace_id: string;
  price_id?: string;
  success_url?: string;
  cancel_url?: string;
  customer_email?: string;
}

export interface CheckoutResponse {
  checkout_url: string | null;
  session_id?: string | null;
  workspace_id: string | null;
  /** Always "pending": entitlements change only after a verified Stripe webhook. */
  status: string;
}

export const billingApi = {
  async getStatus(): Promise<BillingStatus> {
    return apiClient.get<BillingStatus>('/billing/status');
  },

  async getLimits(workspaceId: string): Promise<WorkspaceLimits> {
    return apiClient.get<WorkspaceLimits>(`/billing/entitlements/${encodeURIComponent(workspaceId)}`);
  },

  /** Platform administrators only: replaces the administrator's grant and the quota. */
  async setLimits(workspaceId: string, data: PlanLimitsUpdate): Promise<WorkspaceLimits> {
    return apiClient.put<WorkspaceLimits>(`/billing/entitlements/${encodeURIComponent(workspaceId)}`, data);
  },

  async createCheckout(data: CheckoutRequest): Promise<CheckoutResponse> {
    return apiClient.post<CheckoutResponse>('/billing/checkout', data);
  },
};
