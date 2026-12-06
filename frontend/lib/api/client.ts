import axios, { AxiosInstance, AxiosError, InternalAxiosRequestConfig } from 'axios';
import { ApiError } from '@/types';
import { getApiBaseUrl } from './runtime';
import { workspaceHeaderFor } from '../workspace';

// REST requests authenticate purely via the httpOnly access_token/
// refresh_token cookies the backend sets on login/refresh (see
// siorf/api/routers/auth.py) — `withCredentials: true` below sends them
// automatically. There is deliberately no code here that reads a token out
// of localStorage or attaches it as an Authorization header: doing so would
// require keeping a readable copy of the token in browser storage, which is
// exactly what an XSS bug on this app (a tool whose entire purpose is
// rendering attacker-supplied strings — scan findings, payloads, evidence)
// could steal for full session takeover. The one place a raw token is still
// needed client-side is the WebSocket handshake (browsers can't attach
// cookies the same way for that), which reads it from the in-memory-only
// Zustand auth store instead — see lib/store/authStore.ts and
// lib/api/websocket.ts.

class ApiClient {
  private client: AxiosInstance;
  private refreshTokenPromise: Promise<string> | null = null;

  constructor() {
    this.client = axios.create({
      baseURL: getApiBaseUrl(),
      headers: {
        'Content-Type': 'application/json',
      },
      withCredentials: true, // For httpOnly cookies
      timeout: 30000, // 30 second timeout
      // Keep connection alive
      httpAgent: typeof window === 'undefined' ? undefined : undefined, // Browser handles this
    });

    this.setupInterceptors();
  }

  private setupInterceptors() {
    // While plan limits are enforced, write requests name the selected workspace.
    this.client.interceptors.request.use((config) => {
      const workspaceId = workspaceHeaderFor(config);
      if (workspaceId) config.headers.set('X-Workspace-Id', workspaceId);
      return config;
    });

    // No request interceptor needed to attach an Authorization header —
    // withCredentials above already sends the httpOnly access_token cookie
    // on every request.

    // Response interceptor - Handle errors and token refresh
    this.client.interceptors.response.use(
      (response) => response,
      async (error: AxiosError<ApiError>) => {
        const originalRequest = error.config as InternalAxiosRequestConfig & { 
          _retry?: boolean;
          _retryCount?: number;
        };

        // Handle socket hang up / connection errors with retry logic
        const isConnectionError = 
          error.code === 'ECONNRESET' || 
          error.code === 'ECONNREFUSED' || 
          error.message?.includes('socket hang up') ||
          error.message?.includes('Network Error');

        if (isConnectionError && originalRequest) {
          const retryCount = originalRequest._retryCount || 0;
          const maxRetries = 3;
          const retryDelay = Math.min(1000 * Math.pow(2, retryCount), 5000); // Exponential backoff, max 5s

          if (retryCount < maxRetries) {
            originalRequest._retryCount = retryCount + 1;
            
            // Wait before retrying
            await new Promise(resolve => setTimeout(resolve, retryDelay));
            
            // Retry the request
            return this.client(originalRequest);
          }
        }

        // Handle 401 Unauthorized - Try to refresh token.
        // Never for the auth endpoints themselves: a 401 from login/refresh/
        // logout means "no session", and refreshing there (then hard-reloading
        // /login) turned a stale session into a request loop that tripped the
        // API rate limiter.
        const requestPath = originalRequest?.url || '';
        const isAuthEndpoint = /\/auth\/(login|refresh|logout|mfa\/verify|mfa\/enroll)\b/.test(requestPath);
        if (error.response?.status === 401 && originalRequest && !originalRequest._retry && !isAuthEndpoint) {
          originalRequest._retry = true;

          try {
            // Refresh token
            await this.refreshAccessToken();
            // Retry original request
            return this.client(originalRequest);
          } catch (refreshError) {
            // Refresh failed - send the user to sign in, unless they are already there.
            if (typeof window !== 'undefined' && !window.location.pathname.startsWith('/login')) {
              window.location.href = '/login';
            }
            return Promise.reject(refreshError);
          }
        }

        // Handle other errors. FastAPI uses `detail`, while the global error
        // wrapper returns `{ success:false, error:{ message, detail } }`.
        const data = error.response?.data as
          | {
              message?: string;
              detail?: string | unknown[] | Record<string, unknown>;
              code?: string;
              details?: Record<string, unknown>;
              error?: {
                message?: string;
                detail?: string | unknown[] | Record<string, unknown>;
                code?: string;
              };
            }
          | undefined;
        const detail = data?.error?.detail ?? data?.detail;
        const detailStr =
          typeof detail === 'string'
            ? detail
            : Array.isArray(detail) && detail[0] && typeof (detail[0] as { msg?: string }).msg === 'string'
              ? (detail[0] as { msg: string }).msg
              : detail &&
                  typeof detail === 'object' &&
                  Array.isArray((detail as { errors?: unknown[] }).errors) &&
                  (detail as { errors: Array<{ msg?: string }> }).errors[0]?.msg
                ? (detail as { errors: Array<{ msg?: string }> }).errors[0].msg
              : undefined;
        // A structured (non-array, non-string) `detail` object - e.g.
        // FastAPI's HTTPException(detail={"error": "target_not_authorized", ...})
        // - carries machine-readable fields callers may need to branch on
        // (siorf/api/routers/saas_intake_discovery.py's authorization-gate
        // 403 is the first such case). Surface it via `details` alongside
        // the generic `details` passthrough below, so it isn't silently
        // dropped in favor of just the flattened message.
        const structuredDetail =
          detail && typeof detail === 'object' && !Array.isArray(detail) ? (detail as Record<string, unknown>) : undefined;
        const apiError: ApiError = {
          message: detailStr || data?.error?.message || data?.message || error.message || 'An error occurred',
          code: data?.error?.code || data?.code,
          details: data?.details || structuredDetail,
        };

        return Promise.reject(apiError);
      }
    );
  }

  private async refreshAccessToken(): Promise<string> {
    // If already refreshing, return the existing promise
    if (this.refreshTokenPromise) {
      return this.refreshTokenPromise;
    }

    this.refreshTokenPromise = (async () => {
      try {
        // No body needed: the backend falls back to the refresh_token
        // httpOnly cookie when the request body doesn't include one (see
        // siorf/api/routers/auth.py's refresh handler), and it re-sets the
        // access_token cookie on success — nothing here needs to touch
        // localStorage or read the token back out.
        const response = await axios.post(
          `${getApiBaseUrl()}/auth/refresh`,
          {},
          { withCredentials: true }
        );
        return response.data.access_token;
      } finally {
        this.refreshTokenPromise = null;
      }
    })();

    return this.refreshTokenPromise;
  }

  // Generic request methods
  async get<T>(url: string, config?: any): Promise<T> {
    const response = await this.client.get<T>(url, config);
    return response.data;
  }

  async post<T>(url: string, data?: any, config?: any): Promise<T> {
    const response = await this.client.post<T>(url, data, config);
    return response.data;
  }

  async put<T>(url: string, data?: any, config?: any): Promise<T> {
    const response = await this.client.put<T>(url, data, config);
    return response.data;
  }

  async delete<T>(url: string, config?: any): Promise<T> {
    const response = await this.client.delete<T>(url, config);
    return response.data;
  }

  async patch<T>(url: string, data?: any, config?: any): Promise<T> {
    const response = await this.client.patch<T>(url, data, config);
    return response.data;
  }

  // File upload with progress tracking
  async upload<T>(
    url: string,
    file: File,
    onProgress?: (progress: number) => void,
    timeout = 30 * 60 * 1000,
    fields?: Record<string, string | number | boolean>
  ): Promise<T> {
    const formData = new FormData();
    formData.append('file', file);
    if (fields) {
      for (const [key, value] of Object.entries(fields)) {
        formData.append(key, String(value));
      }
    }

    const response = await this.client.post<T>(url, formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
      timeout,
      onUploadProgress: (progressEvent) => {
        if (onProgress && progressEvent.total) {
          const progress = Math.round((progressEvent.loaded * 100) / progressEvent.total);
          onProgress(progress);
        }
      },
    });

    return response.data;
  }

  // Get axios instance for advanced usage
  getInstance(): AxiosInstance {
    return this.client;
  }
}

export const apiClient = new ApiClient();

