/** Quick input checks for report templates and schedules; the server validates them again. */

export function parseTemplateConfig(text: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(text.trim() || '{}');
  } catch {
    throw new Error('Configuration is not valid JSON.');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Configuration must be a JSON object.');
  return value as Record<string, unknown>;
}

export function checkCron(expr: string): string {
  const fields = expr.trim().split(/\s+/);
  if (fields.length !== 5 || !fields.every((f) => /^[\d*/,\-A-Za-z]+$/.test(f))) {
    throw new Error('Use a 5-field cron expression, for example "0 9 * * 1".');
  }
  return fields.join(' ');
}
