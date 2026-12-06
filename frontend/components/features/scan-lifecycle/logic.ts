/** Pure helpers for scan lifecycle controls (delete and live progress). */

const LIVE = new Set(['running', 'pending', 'queued']);

export function isLiveStatus(status?: string | null): boolean {
  return LIVE.has(String(status ?? '').toLowerCase());
}

/**
 * Mirrors the backend role map: every `<scanner>:delete` permission is granted to
 * admin and operator only. The server stays authoritative; this only disables the button.
 */
export function canDeleteScans(role?: string | null): boolean {
  return role === 'admin' || role === 'operator';
}

/** A percentage only when the server sent one; "unknown" is never shown as 0. */
export function progressPercent(progress?: { percentage?: unknown } | null): number | null {
  const raw = progress?.percentage;
  if (typeof raw !== 'number' || !Number.isFinite(raw)) return null;
  return Math.round(Math.max(0, Math.min(100, raw)));
}

export function serverMessage(error: unknown, fallback: string): string {
  const message = (error as { message?: unknown } | null | undefined)?.message;
  return typeof message === 'string' && message ? message : fallback;
}
