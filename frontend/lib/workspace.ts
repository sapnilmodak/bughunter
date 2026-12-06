/**
 * The workspace the user is working in, and when it is sent with requests.
 *
 * While plan limits are enforced the server needs to know which workspace a scan is charged to, so
 * every write request names the selected one (X-Workspace-Id) unless it already names a workspace.
 * When limits are not enforced nothing is added, so requests behave as before.
 */

export const WORKSPACE_KEY = 'ic.ws';
export const WORKSPACE_EVENT = 'ic-workspace';
const WRITE_METHODS = new Set(['post', 'put', 'patch']);

let enforced = false;

/** Set by the workspace switcher once it knows whether this user is subject to plan limits. */
export function setPlanEnforcement(value: boolean): void {
  enforced = value;
}

function read(storage: () => Storage): string {
  try {
    return storage().getItem(WORKSPACE_KEY) || '';
  } catch {
    return ''; // storage unavailable
  }
}

/** This tab's choice, else the last one made in this browser. */
export function getSelectedWorkspace(): string {
  if (typeof window === 'undefined') return '';
  return read(() => window.sessionStorage) || read(() => window.localStorage);
}

export function selectWorkspace(workspaceId: string): void {
  if (typeof window === 'undefined') return;
  for (const storage of [() => window.sessionStorage, () => window.localStorage]) {
    try {
      storage().setItem(WORKSPACE_KEY, workspaceId);
    } catch {
      /* storage unavailable */
    }
  }
  window.dispatchEvent(new Event(WORKSPACE_EVENT));
}

export interface OutgoingRequest {
  method?: string;
  url?: string;
  params?: unknown;
  data?: unknown;
  headers?: unknown;
}

function namesWorkspace(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  if (typeof FormData !== 'undefined' && value instanceof FormData) return value.has('workspace_id');
  return Boolean((value as Record<string, unknown>).workspace_id);
}

/** The X-Workspace-Id to add to a request, or null when none should be added. */
export function workspaceHeaderFor(request: OutgoingRequest): string | null {
  if (!enforced || !WRITE_METHODS.has((request.method || 'get').toLowerCase())) return null;
  const headers = (request.headers || {}) as Record<string, unknown>;
  if (headers['X-Workspace-Id'] || headers['x-workspace-id']) return null;
  if (/[?&]workspace_id=/.test(request.url || '') || namesWorkspace(request.params) || namesWorkspace(request.data)) return null;
  return getSelectedWorkspace() || null;
}

/** Query suffix for a websocket that launches work (browsers cannot set headers there). */
export function workspaceQuery(): string {
  const workspaceId = enforced ? getSelectedWorkspace() : '';
  return workspaceId ? `&workspace_id=${encodeURIComponent(workspaceId)}` : '';
}
