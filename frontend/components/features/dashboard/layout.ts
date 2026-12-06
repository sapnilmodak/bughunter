/** Pure model for dashboard customization: section layout and widget definitions. */

export const SECTION_IDS = ['kpis', 'trend', 'breakdown', 'activity', 'widgets'] as const;
export type SectionId = (typeof SECTION_IDS)[number];

export const SECTION_LABELS: Record<SectionId, string> = {
  kpis: 'Headline figures',
  trend: 'Findings trend and severity',
  breakdown: 'Riskiest endpoints and vulnerability types',
  activity: 'Scan pipeline and recent activity',
  widgets: 'My widgets',
};

export interface SectionState {
  id: SectionId;
  visible: boolean;
}

export const defaultSections = (): SectionState[] => SECTION_IDS.map((id) => ({ id, visible: true }));

/**
 * Accepts whatever /dashboard/layout returns: the server default ({columns, widgets}),
 * a saved layout, or the older double-wrapped {layout: {...}} form. Unknown ids are
 * dropped and missing sections are appended as visible, so a new section is never lost.
 */
export function normalizeSections(raw: unknown): SectionState[] {
  const outer = (raw && typeof raw === 'object' ? raw : {}) as { sections?: unknown; layout?: { sections?: unknown } };
  const list = Array.isArray(outer.sections) ? outer.sections : Array.isArray(outer.layout?.sections) ? outer.layout!.sections : [];
  const seen = new Set<SectionId>();
  const result: SectionState[] = [];
  for (const item of list as Array<{ id?: unknown; visible?: unknown } | null>) {
    const id = item?.id as SectionId;
    if (!SECTION_IDS.includes(id) || seen.has(id)) continue;
    seen.add(id);
    result.push({ id, visible: item?.visible !== false });
  }
  for (const id of SECTION_IDS) if (!seen.has(id)) result.push({ id, visible: true });
  return result;
}

export const layoutPayload = (sections: SectionState[]) => ({ version: 1, columns: 12, sections });

export function move<T>(list: T[], index: number, delta: -1 | 1): T[] {
  const target = index + delta;
  if (index < 0 || index >= list.length || target < 0 || target >= list.length) return list;
  const next = list.slice();
  [next[index], next[target]] = [next[target], next[index]];
  return next;
}

export interface Widget {
  widget_id: string;
  widget_type: string;
  title: string;
  config: Record<string, unknown>;
  position: { x: number; y: number; w: number; h: number };
  enabled: boolean;
  shared?: boolean;
}

export const sortWidgets = (widgets: Widget[]): Widget[] =>
  widgets.slice().sort((a, b) => a.position.y - b.position.y || a.position.x - b.position.x);

export const nextRow = (widgets: Widget[]): number => widgets.reduce((max, w) => Math.max(max, w.position.y + 1), 0);

/**
 * Moves one of the caller's widgets past its neighbour and returns the position updates
 * to persist. Only owned widgets are reordered; shared ones cannot be updated.
 */
export function reorderWidgets(widgets: Widget[], widgetId: string, delta: -1 | 1): Array<{ widget_id: string; position: Widget['position'] }> {
  const own = sortWidgets(widgets).filter((w) => !w.shared);
  const index = own.findIndex((w) => w.widget_id === widgetId);
  const next = move(own, index, delta);
  if (next === own) return [];
  return next
    .map((w, row) => ({ widget_id: w.widget_id, position: { ...w.position, x: 0, y: row }, changed: w.position.y !== row || w.position.x !== 0 }))
    .filter((w) => w.changed)
    .map(({ widget_id, position }) => ({ widget_id, position }));
}

export const WIDTHS = [
  { value: 3, label: 'Quarter' },
  { value: 4, label: 'Third' },
  { value: 6, label: 'Half' },
  { value: 8, label: 'Two thirds' },
  { value: 12, label: 'Full width' },
];

export const clampWidth = (w: unknown): number => {
  const n = Math.round(Number(w));
  return Number.isFinite(n) && n >= 1 ? Math.min(12, Math.max(3, n)) : 4;
};

export const STAT_METRICS: Record<string, string> = {
  total_scans: 'Total scans',
  active_scans: 'Active scans',
  completed_scans: 'Completed scans',
  total_findings: 'Total findings',
  high_severity_findings: 'Critical and high findings',
};

export interface WidgetKind {
  key: string;
  label: string;
  widget_type: 'stat' | 'chart' | 'list';
  config: Record<string, unknown>;
}

export const WIDGET_KINDS: WidgetKind[] = [
  ...Object.entries(STAT_METRICS).map(([metric, label]) => ({ key: `stat:${metric}`, label: `Number: ${label}`, widget_type: 'stat' as const, config: { metric } })),
  { key: 'chart:severity_pie', label: 'Chart: severity distribution', widget_type: 'chart', config: { chart: 'severity_pie' } },
  { key: 'chart:timeline', label: 'Chart: vulnerability timeline', widget_type: 'chart', config: { chart: 'timeline' } },
  { key: 'chart:trend_vulnerabilities', label: 'Chart: findings trend line', widget_type: 'chart', config: { chart: 'trend_line', metric: 'vulnerabilities' } },
  { key: 'chart:trend_scans', label: 'Chart: scans trend line', widget_type: 'chart', config: { chart: 'trend_line', metric: 'scans' } },
  { key: 'chart:scan_states', label: 'Chart: scans by state', widget_type: 'chart', config: { chart: 'scan_states' } },
  { key: 'list:recent_activity', label: 'List: recent activity', widget_type: 'list', config: { source: 'recent_activity' } },
  { key: 'list:top_endpoints', label: 'List: riskiest endpoints', widget_type: 'list', config: { source: 'top_endpoints' } },
  { key: 'list:vuln_types', label: 'List: top vulnerability types', widget_type: 'list', config: { source: 'vuln_types' } },
];

/** Which catalog entry a stored widget corresponds to, or null if this UI cannot render it. */
export function widgetKind(widget: { widget_type: string; config?: Record<string, unknown> }): WidgetKind | null {
  const config = widget.config || {};
  return (
    WIDGET_KINDS.find(
      (k) => k.widget_type === widget.widget_type && Object.entries(k.config).every(([key, value]) => config[key] === value),
    ) || null
  );
}

export const usesPeriod = (kind: WidgetKind | null): boolean => kind?.config.chart === 'timeline' || kind?.config.chart === 'trend_line';
