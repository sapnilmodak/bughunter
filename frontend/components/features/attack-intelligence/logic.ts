import type { AttackDataset } from '@/lib/api/attack-intelligence';

/** Only http(s) links are ever turned into anchors; dataset strings are external input. */
export const safeUrl = (u: unknown): string | null => (typeof u === 'string' && /^https?:\/\//i.test(u) ? u : null);

/** Technique ids look like T1234 or T1234.001; everything else (G, C, S ids) is looked up as an entity. */
export const isTechniqueId = (id: string) => /^T\d{4}(\.\d{3})?$/.test(id);

function compareVersions(a: string, b: string): number {
  const x = a.split('.').map(Number);
  const y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d;
  }
  return 0;
}

/** Versions the server can query for a domain (active or superseded datasets only), newest first, without duplicates. */
export function queryableVersions(datasets: Pick<AttackDataset, 'domain' | 'version' | 'status'>[], domain: string): { version: string; active: boolean }[] {
  const out = new Map<string, boolean>();
  for (const d of datasets) {
    if (d.domain !== domain || (d.status !== 'active' && d.status !== 'superseded')) continue;
    out.set(d.version, (out.get(d.version) ?? false) || d.status === 'active');
  }
  return Array.from(out, ([version, active]) => ({ version, active })).sort((a, b) => compareVersions(b.version, a.version));
}
