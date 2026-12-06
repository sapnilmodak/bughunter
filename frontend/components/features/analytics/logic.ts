/**
 * Pure data shaping for the analytics views and dashboard widgets. No React, no I/O,
 * so everything here is unit tested.
 */

/** apiClient rejects with a plain `{ message }` object, not an Error instance. */
export function errorText(error: unknown, fallback = 'The API did not respond.'): string {
  if (typeof error === 'string' && error) return error;
  const message = (error as { message?: unknown } | null | undefined)?.message;
  return typeof message === 'string' && message ? message : fallback;
}

/**
 * UI-only gate that mirrors the server permission. An empty permission list means
 * "not known yet" (right after login), so the control stays enabled and the server decides.
 */
export function can(user: { role?: string; permissions?: string[] } | null | undefined, permission: string): boolean {
  if (!user) return false;
  if (user.role === 'admin') return true;
  if (!user.permissions || user.permissions.length === 0) return true;
  return user.permissions.includes(permission);
}

export function label(value: unknown, fallback = 'unknown'): string {
  if (value === null || value === undefined || value === '') return fallback;
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

export interface Ranked {
  label: string;
  value: number;
}

/** Counts record to a list, largest first (ties broken by name for stable rendering). */
export function rank(record: Record<string, unknown> | null | undefined): Ranked[] {
  return Object.entries(record || {})
    .map(([name, value]) => ({ label: name, value: Number(value) || 0 }))
    .sort((a, b) => b.value - a.value || a.label.localeCompare(b.label));
}

function topKeys<T>(items: T[], key: (item: T) => string, weight: (item: T) => number, limit: number): string[] {
  const totals = new Map<string, number>();
  for (const item of items) totals.set(key(item), (totals.get(key(item)) || 0) + weight(item));
  return Array.from(totals.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([name]) => name);
}

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export interface HeatMatrix {
  columns: string[];
  rows: string[];
  /** values[row][column] */
  values: number[][];
  max: number;
  /** Cells left out because their row or column fell outside the limit. */
  hidden: number;
}

export function heatMatrix(
  cells: Array<{ x: string; y: string; value: number }>,
  maxColumns = 12,
  maxRows = 12,
): HeatMatrix {
  const columns = topKeys(cells, (c) => label(c.x), (c) => c.value, maxColumns);
  const rows = topKeys(cells, (c) => label(c.y), (c) => c.value, maxRows);
  // Severity reads best in its natural order rather than by volume.
  const severityRank = (name: string) => SEVERITY_ORDER.indexOf(name.toLowerCase());
  if (rows.length && rows.every((r) => severityRank(r) >= 0)) rows.sort((a, b) => severityRank(a) - severityRank(b));
  const values = rows.map(() => columns.map(() => 0));
  let max = 0;
  let hidden = 0;
  for (const cell of cells) {
    const r = rows.indexOf(label(cell.y));
    const c = columns.indexOf(label(cell.x));
    if (r < 0 || c < 0) {
      hidden += 1;
      continue;
    }
    values[r][c] += cell.value;
    max = Math.max(max, values[r][c]);
  }
  return { columns, rows, values, max, hidden };
}

export const OTHER = 'Other';

export interface Flow {
  sources: Ranked[];
  targets: Ranked[];
  links: Array<{ source: string; target: string; value: number }>;
  total: number;
}

/** Two-column flow: keeps the busiest nodes per side and folds the rest into "Other". */
export function flowLayout(
  links: Array<{ source: string; target: string; value: number }>,
  limit = 8,
): Flow {
  const keepSources = new Set(topKeys(links, (l) => label(l.source), (l) => l.value, limit));
  const keepTargets = new Set(topKeys(links, (l) => label(l.target), (l) => l.value, limit));
  const merged = new Map<string, { source: string; target: string; value: number }>();
  const sources = new Map<string, number>();
  const targets = new Map<string, number>();
  let total = 0;
  for (const link of links) {
    const source = keepSources.has(label(link.source)) ? label(link.source) : OTHER;
    const target = keepTargets.has(label(link.target)) ? label(link.target) : OTHER;
    const key = JSON.stringify([source, target]);
    const entry = merged.get(key) || { source, target, value: 0 };
    entry.value += link.value;
    merged.set(key, entry);
    sources.set(source, (sources.get(source) || 0) + link.value);
    targets.set(target, (targets.get(target) || 0) + link.value);
    total += link.value;
  }
  const order = (map: Map<string, number>) =>
    Array.from(map.entries())
      .map(([name, value]) => ({ label: name, value }))
      .sort((a, b) => Number(a.label === OTHER) - Number(b.label === OTHER) || b.value - a.value || a.label.localeCompare(b.label));
  const orderedSources = order(sources);
  const orderedTargets = order(targets);
  const sourceIndex = new Map(orderedSources.map((n, i) => [n.label, i]));
  const targetIndex = new Map(orderedTargets.map((n, i) => [n.label, i]));
  return {
    sources: orderedSources,
    targets: orderedTargets,
    links: Array.from(merged.values()).sort(
      (a, b) => sourceIndex.get(a.source)! - sourceIndex.get(b.source)! || targetIndex.get(a.target)! - targetIndex.get(b.target)!,
    ),
    total,
  };
}

/**
 * /charts/network-graph (findings) returns endpoint nodes only, one edge per finding, and
 * edges that point at vulnerability names with no node. This aggregates the edges into
 * endpoint -> vulnerability links with real counts.
 */
export function aggregateEdges(
  edges: Array<{ from: unknown; to: unknown; value?: number }>,
): Array<{ source: string; target: string; value: number }> {
  const merged = new Map<string, { source: string; target: string; value: number }>();
  for (const edge of edges) {
    const source = label(edge.from);
    const target = label(edge.to);
    const key = JSON.stringify([source, target]);
    const entry = merged.get(key) || { source, target, value: 0 };
    entry.value += Number(edge.value) || 1;
    merged.set(key, entry);
  }
  return Array.from(merged.values());
}

export const TIMELINE_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type TimelineSeverity = (typeof TIMELINE_SEVERITIES)[number];

export interface DayStack {
  day: string;
  total: number;
  parts: Record<TimelineSeverity | 'other', number>;
}

/** /charts/vulnerability-timeline returns one row per scan; this stacks them per calendar day. */
export function timelineByDay(
  rows: Array<{ date: string; vulnerabilities: number } & Partial<Record<TimelineSeverity, number>>>,
): DayStack[] {
  const days = new Map<string, DayStack>();
  for (const row of rows) {
    const day = String(row.date).slice(0, 10);
    const entry = days.get(day) || { day, total: 0, parts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, other: 0 } };
    let classified = 0;
    for (const severity of TIMELINE_SEVERITIES) {
      const n = Number(row[severity]) || 0;
      entry.parts[severity] += n;
      classified += n;
    }
    const total = Number(row.vulnerabilities) || 0;
    // Anything the server counted but did not classify stays visible instead of vanishing.
    entry.parts.other += Math.max(0, total - classified);
    entry.total += Math.max(total, classified);
    days.set(day, entry);
  }
  return Array.from(days.values()).sort((a, b) => a.day.localeCompare(b.day));
}

/** Findings the server did not place in any of its status buckets. */
export function unclassified(total: number, breakdown: Record<string, number>): number {
  const counted = Object.values(breakdown).reduce((s, v) => s + (Number(v) || 0), 0);
  return Math.max(0, total - counted);
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return 'unavailable';
  if (seconds < 60) return `${seconds < 10 ? seconds.toFixed(1) : Math.round(seconds)}s`;
  const total = Math.round(seconds);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  return h ? `${h}h ${m}m` : `${m}m ${total % 60}s`;
}
