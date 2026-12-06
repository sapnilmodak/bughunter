/** Client-side mirror of the checks in campaigns governance record_event (the server remains the authority). */
export const OBSERVATION_TYPE = /^op\.[a-z0-9_.]{1,40}$/;

export function parsePayload(text: string): { value: Record<string, unknown> | null; error: string } {
  let v: unknown;
  try { v = JSON.parse(text.trim() || '{}'); } catch { return { value: null, error: 'The payload is not valid JSON.' }; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { value: null, error: 'The payload must be a JSON object.' };
  return { value: v as Record<string, unknown>, error: '' };
}
