import { CONSOLE_COLOR } from '@/components/console';
import type { ScanSource, Severity, SSDLCControl, SSDLCWorkspace } from '@/lib/api/ssdlc';

export const inputClass =
  'rounded border border-veil/10 bg-shade/20 px-3 py-2 text-sm text-text-primary placeholder:text-text-secondary/60 focus:outline-none focus:ring-1 focus:ring-primary/50';

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: CONSOLE_COLOR.red,
  high: CONSOLE_COLOR.amber,
  medium: CONSOLE_COLOR.gold,
  low: CONSOLE_COLOR.blue,
  info: CONSOLE_COLOR.muted,
};

export const SCAN_SOURCES: Array<{ id: ScanSource; label: string }> = [
  { id: 'sast', label: 'SAST' },
  { id: 'sca', label: 'SCA / SBOM' },
  { id: 'secrets', label: 'Secrets' },
  { id: 'container', label: 'Container / IaC' },
  { id: 'scanner_module', label: 'Authenticated DAST / API' },
];

export const humanize = (id: string) => id.replace(/_/g, ' ');

export function formatTime(ts?: number | null): string {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString();
}

export function timeAgo(ts?: number | null): string {
  if (!ts) return '—';
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/** Scan source implied by a control's `satisfied_by`, e.g. "scan:sast" -> "sast". */
export function scanSourceOf(control: SSDLCControl): ScanSource | undefined {
  const m = /^scan:(.+)$/.exec(control.satisfied_by ?? '');
  return m ? (m[1] as ScanSource) : undefined;
}

/** How the platform expects a control to be satisfied, in words. */
export function satisfiedByLabel(control: SSDLCControl): string {
  const by = control.satisfied_by ?? 'manual';
  if (by.startsWith('scan:')) return 'Attach a completed scan';
  if (by === 'ai:inventory') return 'Validate AI/ML inventory';
  if (by === 'ai:codebase') return 'Run AI codebase audit';
  if (by === 'derived:findings') return 'Resolve critical/high findings';
  if (by === 'derived:approval') return 'Record a release approval';
  return 'Manual attestation';
}

export function controlStats(ws: SSDLCWorkspace) {
  const all = ws.phases.flatMap((p) => p.controls);
  const passed = all.filter((c) => c.status === 'passed').length;
  const failed = all.filter((c) => c.status === 'failed').length;
  const pending = all.filter((c) => c.status === 'pending').length;
  const missing = all.length - passed - failed - pending;
  return { total: all.length, passed, failed, pending, missing };
}

export function severityCounts(ws: SSDLCWorkspace, openOnly = true): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of ws.findings ?? []) {
    if (openOnly && f.status === 'closed') continue;
    if (f.severity in counts) counts[f.severity] += 1;
  }
  return counts;
}

/** Download a Blob returned by the authenticated API client. */
export function saveBlob(data: unknown, filename: string, type: string) {
  const blob = data instanceof Blob ? data : new Blob([data as BlobPart], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function apiErrorMessage(error: unknown, fallback: string): string {
  const e = error as { response?: { data?: { detail?: unknown } }; message?: string };
  const detail = e?.response?.data?.detail;
  if (typeof detail === 'string' && detail) return detail;
  return e?.message || fallback;
}
