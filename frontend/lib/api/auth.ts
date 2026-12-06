import { apiClient } from './client';

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  user_id: string;
  username: string;
  role: string;
}

export interface AuthUser {
  user_id: string;
  username: string;
  role: string;
  permissions: string[];
}

/** The password was right but a second factor (or first-time enrolment) is still needed. */
export interface MfaChallenge {
  mfa_required: true;
  enrollment_required: boolean;
  mfa_token: string;
}

export function isMfaChallenge(response: LoginResponse | MfaChallenge): response is MfaChallenge {
  return (response as MfaChallenge).mfa_required === true;
}

export interface MfaEnrollment {
  secret: string;
  otpauth_uri: string;
}

export const mfaApi = {
  verify: (mfa_token: string, code: string): Promise<LoginResponse> =>
    apiClient.post('/auth/mfa/verify', { mfa_token, code }),
  enrollStart: (mfa_token: string): Promise<MfaEnrollment> =>
    apiClient.post('/auth/mfa/enroll/start', { mfa_token }),
  enrollConfirm: (mfa_token: string, code: string): Promise<LoginResponse & { recovery_codes: string[] }> =>
    apiClient.post('/auth/mfa/enroll/confirm', { mfa_token, code }),
  status: (): Promise<{ enabled: boolean; required: boolean; recovery_codes_remaining: number }> =>
    apiClient.get('/auth/mfa/status'),
  setup: (password: string): Promise<MfaEnrollment> => apiClient.post('/auth/mfa/setup', { password }),
  enable: (code: string): Promise<{ recovery_codes: string[] }> => apiClient.post('/auth/mfa/enable', { code }),
  disable: (password: string, code: string): Promise<{ enabled: boolean }> =>
    apiClient.post('/auth/mfa/disable', { password, code }),
  newRecoveryCodes: (code: string): Promise<{ recovery_codes: string[] }> =>
    apiClient.post('/auth/mfa/recovery-codes', { code }),
  policy: (): Promise<{ required_roles: string[]; available_roles: string[] }> => apiClient.get('/auth/mfa/policy'),
  setPolicy: (required_roles: string[]): Promise<{ required_roles: string[]; available_roles: string[] }> =>
    apiClient.put('/auth/mfa/policy', { required_roles }),
};

export interface ScimToken {
  token_id: string;
  name: string;
  created_at: number;
  revoked_at: number | null;
  last_used_at: number | null;
}

export const scimApi = {
  tokens: (): Promise<{ tokens: ScimToken[]; base_path: string }> => apiClient.get('/identity/scim/tokens'),
  createToken: (name: string): Promise<{ token_id: string; token: string }> =>
    apiClient.post('/identity/scim/tokens', { name }),
  revokeToken: (tokenId: string): Promise<unknown> => apiClient.delete(`/identity/scim/tokens/${tokenId}`),
};

export const authApi = {
  /**
   * Login with username and password
   */
  async login(credentials: LoginRequest): Promise<LoginResponse | MfaChallenge> {
    return apiClient.post<LoginResponse | MfaChallenge>('/auth/login', credentials);
  },

  /**
   * SAML sign-in availability
   */
  async samlStatus(): Promise<{ enabled: boolean; available: boolean; detail: string }> {
    return apiClient.get('/auth/saml/status');
  },

  /**
   * Refresh access token
   */
  async refreshToken(): Promise<{ access_token: string; token_type: string }> {
    return apiClient.post('/auth/refresh', {});
  },

  /**
   * Logout user
   */
  async logout(): Promise<{ message?: string; saml_logout_url?: string }> {
    return apiClient.post('/auth/logout', {});
  },

  /**
   * Get current user info
   */
  async getCurrentUser(): Promise<AuthUser> {
    return apiClient.get<AuthUser>('/auth/me');
  },
};

