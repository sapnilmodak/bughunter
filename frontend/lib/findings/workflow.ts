/** Pure helpers for the findings / reports / search workflows. No I/O here. */

/** Statuses the bulk endpoint may set. Statuses that need a justification (accepted-risk,
 * false-positive, revoke_recommended) or proof (verified) must go through the single-finding
 * actions; the bulk endpoint rejects them (siorf/api/routers/findings.py BULK_UPDATE_STATUSES). */
export const BULK_STATUSES = ['open', 'in-progress', 'triaged', 'fixed'] as const;

export const RECORD_STATUSES = [
  'open',
  'in-progress',
  'triaged',
  'accepted-risk',
  'false-positive',
  'fixed',
  'retest-needed',
  'verified',
  'revoke_recommended',
] as const;

/** The backend's finding id: `<scan_id>_<index>`. Scan ids may themselves contain underscores. */
export function findingKey(finding: { scan_id: string; finding_index: number }): string {
  return `${finding.scan_id}_${finding.finding_index}`;
}

export function parseFindingId(id: string): { scanId: string; index: number } | null {
  const match = /^(.+)_(\d+)$/.exec(String(id || '').trim());
  return match ? { scanId: match[1], index: Number(match[2]) } : null;
}

export interface FindingPage<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

/** GET /findings answers with a bare array and no total: a full page means "there may be more". */
export function toFindingPage<T>(response: unknown, limit: number, offset: number): FindingPage<T> {
  if (!Array.isArray(response)) {
    const wrapped = response as Partial<FindingPage<T>> | null;
    if (wrapped && Array.isArray(wrapped.items)) {
      const total = wrapped.total ?? offset + wrapped.items.length;
      return { items: wrapped.items, total, limit, offset, has_more: offset + wrapped.items.length < total };
    }
    throw new Error('Unexpected response from /findings');
  }
  const items = response as T[];
  return { items, total: offset + items.length, limit, offset, has_more: items.length >= limit && limit > 0 };
}

export interface SavedFilterForm {
  severity?: string[];
  status?: string[];
  vulnType?: string;
  scanId?: string;
  owner?: string;
  slaPolicy?: string;
  overdueOnly?: boolean;
  confidenceMin?: string;
  endpointPattern?: string;
  parameterPattern?: string;
}

/** Criteria keys are the ones GET /findings/filters/{id}/apply reads. Blank fields are omitted. */
export function buildFilterCriteria(form: SavedFilterForm): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const text = (key: string, value?: string) => {
    if (value && value.trim()) out[key] = value.trim();
  };
  if (form.severity?.length) out.severity = form.severity.join(',');
  if (form.status?.length) out.status = form.status.join(',');
  text('type', form.vulnType);
  text('scan_id', form.scanId);
  text('owner', form.owner);
  text('sla_policy', form.slaPolicy);
  text('endpoint_pattern', form.endpointPattern);
  text('parameter_pattern', form.parameterPattern);
  if (form.overdueOnly) out.overdue_only = true;
  if (form.confidenceMin && form.confidenceMin.trim()) {
    const pct = Number(form.confidenceMin);
    if (!Number.isFinite(pct) || pct < 0 || pct > 100) throw new Error('Minimum confidence must be between 0 and 100.');
    out.confidence_min = pct / 100;
  }
  return out;
}

export function describeCriteria(filters: Record<string, unknown> | null | undefined): string {
  const parts = Object.entries(filters || {})
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${Array.isArray(v) ? v.join(', ') : String(v)}`);
  return parts.length ? parts.join(' · ') : 'No criteria (matches everything)';
}

type PermissionHolder = { permissions?: string[] | null } | null | undefined;

/** A reason to disable an action, or null. Unknown permissions never disable: the server decides. */
export function permissionGate(user: PermissionHolder, permission: string): string | null {
  const held = user?.permissions;
  if (!held || held.length === 0) return null;
  if (held.includes(permission) || held.includes('system:admin')) return null;
  return `Requires the ${permission} permission`;
}

export function errorText(error: unknown, fallback = 'Request failed.'): string {
  const e = error as { message?: unknown; response?: { data?: { detail?: unknown } } } | null | undefined;
  const detail = e?.response?.data?.detail ?? e?.message;
  return typeof detail === 'string' && detail ? detail : fallback;
}

export interface BatchOutcome {
  ok: string[];
  failed: { id: string; message: string }[];
}

/** Apply a per-finding action one at a time: the server rewrites a scan's whole finding list. */
export async function runSequentially(ids: string[], action: (id: string) => Promise<unknown>): Promise<BatchOutcome> {
  const outcome: BatchOutcome = { ok: [], failed: [] };
  for (const id of ids) {
    try {
      await action(id);
      outcome.ok.push(id);
    } catch (error) {
      outcome.failed.push({ id, message: errorText(error) });
    }
  }
  return outcome;
}

export const MAX_LIVE_RETRIES = 8;

/** Exponential backoff in ms: 1s, 2s, 4s ... capped at 30s. */
export function reconnectDelay(attempt: number): number {
  return Math.min(1000 * 2 ** Math.max(0, attempt), 30000);
}

export function splitLines(text: string): string[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
}

