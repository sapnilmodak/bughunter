/** Keys list endpoints commonly wrap their rows in. Checked in order. */
const LIST_KEYS = ['items', 'results', 'data', 'records', 'rows', 'entries'] as const;

/**
 * Normalise an API list response to an array so a page never crashes on
 * `.map` / `.filter` when an endpoint returns a wrapper object, `null`, or an
 * error body instead of a bare array.
 *
 * - arrays are returned as-is
 * - for objects, the first array found under `keys` (then the common wrapper
 *   keys above) is returned
 * - anything else becomes `[]`
 */
export function asArray<T = any>(value: unknown, ...keys: string[]): T[] {
  if (Array.isArray(value)) return value as T[];
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    for (const key of [...keys, ...LIST_KEYS]) {
      if (Array.isArray(record[key])) return record[key] as T[];
    }
  }
  return [];
}
