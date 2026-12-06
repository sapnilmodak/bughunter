/** Pure helpers for the console / account pages. No I/O. */

/** apiClient rejects with a plain `{ message }` object, not an Error instance. */
export function errorText(err: unknown, fallback = 'The request failed.'): string {
  const message = (err as { message?: unknown } | null | undefined)?.message;
  return typeof message === 'string' && message.trim() ? message : fallback;
}

export function isPlatformAdmin(user?: { role?: string; permissions?: string[] } | null): boolean {
  return Boolean(user && (user.role?.toLowerCase() === 'admin' || user.permissions?.includes('system:admin')));
}

export type SafePreview =
  | { kind: 'image'; src: string }
  | { kind: 'text'; text: string }
  | { kind: 'unavailable'; reason: string };

/**
 * File previews are attacker-controlled. Only two shapes are rendered: a PNG
 * thumbnail (base64 checked, so nothing else can be smuggled into the data URL)
 * and plain text. Nothing is ever interpreted as HTML.
 */
export function safePreview(p?: { preview_type?: string | null; preview_data?: unknown; content_type?: string | null } | null): SafePreview {
  const data = typeof p?.preview_data === 'string' ? p.preview_data : null;
  if (p?.preview_type === 'image' && data && /^[A-Za-z0-9+/]+={0,2}$/.test(data)) {
    return { kind: 'image', src: `data:image/png;base64,${data}` };
  }
  if (p?.preview_type === 'text' && data !== null) return { kind: 'text', text: data };
  if (p?.preview_type === 'pdf') return { kind: 'unavailable', reason: 'The server does not render PDF previews. Download the file to read it.' };
  return { kind: 'unavailable', reason: `No preview for ${p?.content_type || 'this file type'}. Download the file instead.` };
}

/** The server lists plugins by name and has no separate id; the name is the id its routes accept. */
export function normalizeExtension<T extends { extension_id?: string; name?: string }>(raw: T): T & { extension_id: string } {
  return { ...raw, extension_id: raw.extension_id || raw.name || '' };
}

/** Relative `.py` file name inside the plugin directory. The server enforces the same rule. */
export function isPluginFileName(value: string): boolean {
  const v = value.trim();
  if (!/\.py$/i.test(v) || /^([\\/]|[A-Za-z]:)/.test(v)) return false;
  return !v.split(/[\\/]/).includes('..');
}

export function parseJsonObject(text: string): { value: Record<string, unknown> } | { error: string } {
  try {
    const value = JSON.parse(text.trim() || '{}');
    if (!value || typeof value !== 'object' || Array.isArray(value)) return { error: 'Enter a JSON object, for example {"key": "value"}.' };
    return { value: value as Record<string, unknown> };
  } catch (e) {
    return { error: `Invalid JSON: ${(e as Error).message}` };
  }
}

/** A blank secret means "keep the stored one": the server overwrites it with whatever string it receives. */
export function withoutBlankSecret<T extends { secret?: string }>(data: T): T {
  if (data.secret) return data;
  const { secret: _blank, ...rest } = data;
  return rest as T;
}

/** Editing a schedule replaces the whole scan_config, so keep the keys the form does not show. */
export function mergeScanConfig(
  existing: Record<string, unknown> | undefined,
  next: Record<string, unknown>,
): Record<string, unknown> {
  const merged = { ...(existing || {}), ...next };
  if (existing && 'config' in existing) merged.config = existing.config;
  return merged;
}
