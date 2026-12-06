/** Diff builders for PATCH /redteam/controllers/{id} and /redteam/endpoints/{id}: the server applies every field that is present, so only changes are sent. */
import type { Controller, Endpoint } from '@/lib/api/redteam-ops';

export interface Patch { body: Record<string, unknown> | null; error: string }

const parseObject = (text: string, label: string): Record<string, unknown> => {
  let v: unknown;
  try { v = JSON.parse(text || '{}'); } catch { throw new Error(`${label} is not valid JSON`); }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error(`${label} must be a JSON object`);
  return v as Record<string, unknown>;
};
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const finish = (rowVersion: number, build: (body: Record<string, unknown>) => void): Patch => {
  const body: Record<string, unknown> = {};
  try { build(body); } catch (e) { return { body: null, error: (e as Error).message }; }
  return { body: Object.keys(body).length ? { ...body, expected_version: rowVersion } : null, error: '' };
};

/** Token lifetimes to offer: never more than the selected endpoint's policy allows (the server's default maximum, also used with no endpoint, is 3600 s). */
export function ttlOptions(maxSeconds: number): [number, string][] {
  const fit = ([[900, '15 min'], [3600, '1 hour'], [86400, '24 hours']] as [number, string][]).filter(([s]) => s <= maxSeconds);
  return fit.length ? fit : [[maxSeconds, `${maxSeconds} seconds (endpoint maximum)`]];
}

/** `datetime-local` value (local time, minute precision) for a unix time in seconds. */
export function toLocalInput(unix: number | null | undefined): string {
  if (!unix) return '';
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function controllerPatch(c: Controller, f: { controller_name: string; version: string; endpoint_reference: string; certificate_reference: string; config: string }): Patch {
  return finish(c.row_version, (body) => {
    const name = f.controller_name.trim();
    if (!name) throw new Error('Name is required');
    if (name !== c.controller_name) body.controller_name = name;
    for (const k of ['version', 'endpoint_reference', 'certificate_reference'] as const) if (f[k].trim() !== (c[k] ?? '')) body[k] = f[k].trim() || null;
    const config = parseObject(f.config, 'Configuration');
    if (!same(config, c.config ?? {})) body.config = config;
  });
}

export function endpointPatch(e: Endpoint, f: { allowed_networks: string; enrollment_policy: string; connection_limit: string; certificate_reference: string; expires_at: string }): Patch {
  return finish(e.row_version, (body) => {
    const networks = f.allowed_networks.split(/[\s,]+/).filter(Boolean);
    if (!same(networks, e.allowed_networks)) body.allowed_networks = networks;
    const limit = Number(f.connection_limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 10000) throw new Error('Connection limit must be a whole number from 1 to 10000');
    if (limit !== e.connection_limit) body.connection_limit = limit;
    if (f.certificate_reference.trim() !== (e.certificate_reference ?? '')) body.certificate_reference = f.certificate_reference.trim() || null;
    if (f.expires_at !== toLocalInput(e.expires_at)) {
      const t = f.expires_at ? new Date(f.expires_at).getTime() : null;
      if (t !== null && Number.isNaN(t)) throw new Error('Expiry is not a date and time');
      body.expires_at = t === null ? null : Math.floor(t / 1000);
    }
    const policy = parseObject(f.enrollment_policy, 'Enrollment policy');
    if (!same(policy, e.enrollment_policy ?? {})) body.enrollment_policy = policy;
  });
}
