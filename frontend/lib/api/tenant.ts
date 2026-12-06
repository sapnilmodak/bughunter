/**
 * The team workspace SSDLC, SaaS intake, mobile and code-scan (SAST, SCA, secrets, container,
 * CSPM, code audit, scan diff) requests act in. The API refuses them without one. Same sessionStorage key as the other workspace-scoped screens, so the choice carries over.
 * It is sent as the `workspace_id` query parameter (no extra CORS header needed).
 */
const KEY = 'ic.ws';
let fallback = '';

export function storedTenant(): string {
  try {
    return window.sessionStorage.getItem(KEY) || fallback;
  } catch {
    return fallback;
  }
}

export function storeTenant(workspaceId: string): void {
  fallback = workspaceId;
  try {
    window.sessionStorage.setItem(KEY, workspaceId);
  } catch {
    /* storage unavailable: the in-memory value is used */
  }
}

export function tenantParams<T extends object>(params?: T) {
  return { ...(params ?? ({} as T)), workspace_id: storedTenant() || undefined };
}

/** Request config carrying the workspace, merged with any other axios options. */
export function tenantConfig<T extends { params?: object }>(config?: T) {
  return { ...(config ?? ({} as T)), params: tenantParams(config?.params) };
}

/** For helpers that take only a URL (file uploads). */
export function tenantUrl(url: string): string {
  const workspaceId = storedTenant();
  return workspaceId ? `${url}?workspace_id=${encodeURIComponent(workspaceId)}` : url;
}
