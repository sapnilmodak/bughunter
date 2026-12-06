'use client';

/** Persisted dashboard customization: section layout and the user's own widgets. */
import '@/components/features/analytics/analytics.css';
import Link from 'next/link';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowDown, ArrowUp, LayoutGrid, Pencil, Plus, Trash2 } from 'lucide-react';
import { Panel } from '@/components/console';
import { ConfirmDialog, Switch } from '@/components/admin/AdminKit';
import { EmptyState, relTime } from '@/components/overview';
import { CustomChart, QueryState, RankedBars, SeverityPieChart, TimelineChart, TrendLineChart } from '@/components/features/analytics/ChartViews';
import { can, errorText, label, rank } from '@/components/features/analytics/logic';
import { analyticsApi, type AnalyticsPeriod } from '@/lib/api/analytics';
import type { TrendMetric } from '@/lib/api/charts';
import { dashboardApi } from '@/lib/api/dashboard';
import { useAuthStore } from '@/lib/store/authStore';
import { useUIStore } from '@/lib/store/uiStore';
import {
  SECTION_LABELS,
  STAT_METRICS,
  WIDGET_KINDS,
  WIDTHS,
  clampWidth,
  layoutPayload,
  move,
  nextRow,
  reorderWidgets,
  sortWidgets,
  usesPeriod,
  widgetKind,
  type SectionState,
  type Widget,
} from './layout';

export const LAYOUT_KEY = ['dashboard-layout'];
const WIDGETS_KEY = ['dashboard-widgets'];

export function useWidgets() {
  return useQuery({
    queryKey: WIDGETS_KEY,
    queryFn: async (): Promise<Widget[]> => sortWidgets((await dashboardApi.getWidgets()).widgets || []),
  });
}

/* ---------- rendering ---------- */

function StatBody({ metric }: { metric: string }) {
  const query = useQuery({ queryKey: ['dashboard-stats'], queryFn: () => dashboardApi.getQuickStats() });
  return (
    <QueryState query={query}>
      {(stats: Record<string, unknown>) => (
        <>
          <div className="an2-stat">{typeof stats[metric] === 'number' ? (stats[metric] as number).toLocaleString() : 'Unavailable'}</div>
          <p className="an2-note">{STAT_METRICS[metric]}{metric.includes('findings') ? ' (counted over up to 100 scans)' : ''}</p>
        </>
      )}
    </QueryState>
  );
}

function ActivityBody() {
  const query = useQuery({ queryKey: ['dashboard-activity'], queryFn: () => dashboardApi.getRecentActivity(8) });
  return (
    <QueryState query={query}>
      {(data: { activities?: Array<Record<string, unknown>> }) =>
        !data.activities?.length ? (
          <EmptyState icon={LayoutGrid} text="No recent activity." />
        ) : (
          <div className="an2-list">
            {data.activities.map((a, i) => (
              <div className="an2-list-row" key={i}>
                <span className="grow">
                  <Link href={a.scan_id ? `/scans/${encodeURIComponent(String(a.scan_id))}` : '/scans'}>{label(a.target, 'Unknown target')}</Link>
                  <small>{label(a.action)} - {relTime(a.timestamp as number)}</small>
                </span>
              </div>
            ))}
          </div>
        )
      }
    </QueryState>
  );
}

function RankedBody({ source }: { source: 'top_endpoints' | 'vuln_types' }) {
  const query = useQuery({ queryKey: ['dashboard-analytics'], queryFn: () => analyticsApi.getDashboard() });
  return (
    <QueryState query={query}>
      {(data: any) => {
        const rows =
          source === 'top_endpoints'
            ? (data.top_vulnerable_endpoints || []).map((e: any) => ({ label: label(e.endpoint), value: Number(e.count) || 0 }))
            : rank(data.vulnerability_types);
        return rows.length ? <RankedBars rows={rows} limit={8} /> : <EmptyState icon={LayoutGrid} text="Nothing recorded yet." />;
      }}
    </QueryState>
  );
}

function WidgetBody({ widget }: { widget: Widget }) {
  const kind = widgetKind(widget);
  if (!kind) {
    return <EmptyState icon={LayoutGrid} text={`This dashboard cannot render a "${widget.widget_type}" widget with this configuration.`} />;
  }
  const config = kind.config as { metric?: string; chart?: string; source?: string };
  const period = (['7d', '30d', '90d', '1y'].includes(String(widget.config.period)) ? widget.config.period : '30d') as AnalyticsPeriod;
  if (kind.widget_type === 'stat') return <StatBody metric={config.metric!} />;
  if (kind.widget_type === 'list') {
    return config.source === 'recent_activity' ? <ActivityBody /> : <RankedBody source={config.source as 'top_endpoints' | 'vuln_types'} />;
  }
  if (config.chart === 'severity_pie') return <SeverityPieChart />;
  if (config.chart === 'timeline') return <TimelineChart period={period} compact />;
  if (config.chart === 'trend_line') return <TrendLineChart metric={config.metric as TrendMetric} period={period} height={180} />;
  return <CustomChart type="bar" />;
}

export function WidgetGrid({ onCustomize }: { onCustomize: () => void }) {
  const widgets = useWidgets();
  if (widgets.isError) {
    return (
      <Panel title="My widgets" icon={LayoutGrid}>
        <div className="ov-empty" role="alert">
          <span>Widgets could not be loaded: {errorText(widgets.error)}</span>
          <button type="button" className="an2-btn" onClick={() => widgets.refetch()}>Retry</button>
        </div>
      </Panel>
    );
  }
  const visible = (widgets.data || []).filter((w) => w.enabled);
  if (!visible.length) return null;
  return (
    <div className="an2-widgets">
      {visible.map((w) => (
        <div key={w.widget_id} style={{ ['--span' as string]: clampWidth(w.position.w) }}>
          <Panel
            title={w.title}
            aside={<button type="button" className="an2-btn" onClick={onCustomize} aria-label={`Edit widget ${w.title}`}><Pencil size={13} aria-hidden /></button>}
          >
            <WidgetBody widget={w} />
          </Panel>
        </div>
      ))}
    </div>
  );
}

/* ---------- customizer ---------- */

function useAllowed() {
  const user = useAuthStore((s) => s.user);
  return {
    create: can(user, 'scans:create'),
    update: can(user, 'scans:update'),
    remove: can(user, 'scans:delete'),
  };
}

function SectionEditor({ saved }: { saved: SectionState[] }) {
  const [draft, setDraft] = useState<SectionState[] | null>(null);
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const allowed = useAllowed();
  const sections = draft || saved;
  const save = useMutation({
    mutationFn: (next: SectionState[]) => dashboardApi.saveLayout(layoutPayload(next)),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: LAYOUT_KEY });
      setDraft(null);
      addToast('Dashboard layout saved', 'success');
    },
    onError: (e) => addToast(`Layout not saved: ${errorText(e)}`, 'error'),
  });
  return (
    <Panel title="Sections" icon={LayoutGrid} aside={draft ? <span>Unsaved changes</span> : undefined}>
      <div className="an2-list">
        {sections.map((s, i) => (
          <div className="an2-list-row" key={s.id}>
            <span className="grow">{SECTION_LABELS[s.id]}</span>
            <Switch label={`Show ${SECTION_LABELS[s.id]}`} checked={s.visible} disabled={!allowed.update} onChange={(v) => setDraft(sections.map((x) => (x.id === s.id ? { ...x, visible: v } : x)))} />
            <button type="button" className="an2-btn" aria-label={`Move ${SECTION_LABELS[s.id]} up`} disabled={!allowed.update || i === 0} onClick={() => setDraft(move(sections, i, -1))}><ArrowUp size={13} aria-hidden /></button>
            <button type="button" className="an2-btn" aria-label={`Move ${SECTION_LABELS[s.id]} down`} disabled={!allowed.update || i === sections.length - 1} onClick={() => setDraft(move(sections, i, 1))}><ArrowDown size={13} aria-hidden /></button>
          </div>
        ))}
      </div>
      <div className="an2-controls" style={{ marginTop: 12 }}>
        <button type="button" className="an2-btn an2-btn-primary" disabled={!allowed.update || !draft || save.isPending} onClick={() => draft && save.mutate(draft)}>
          {save.isPending ? 'Saving...' : 'Save layout'}
        </button>
        <button type="button" className="an2-btn" disabled={!draft || save.isPending} onClick={() => setDraft(null)}>Discard</button>
      </div>
      {!allowed.update && <p className="an2-note">Changing the layout needs the scans:update permission.</p>}
    </Panel>
  );
}

interface FormState {
  id: string | null;
  kind: string;
  title: string;
  width: number;
  period: AnalyticsPeriod;
}

const EMPTY_FORM: FormState = { id: null, kind: WIDGET_KINDS[0].key, title: '', width: 4, period: '30d' };

function WidgetEditor() {
  const widgets = useWidgets();
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const allowed = useAllowed();
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [doomed, setDoomed] = useState<Widget | null>(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: WIDGETS_KEY });
  const failed = (what: string) => (e: unknown) => addToast(`${what}: ${errorText(e)}`, 'error');
  const kind = WIDGET_KINDS.find((k) => k.key === form.kind) || null;
  const editing = widgets.data?.find((w) => w.widget_id === form.id) || null;

  const submit = useMutation({
    mutationFn: async (value: FormState) => {
      const title = value.title.trim() || kind?.label.replace(/^[^:]+: /, '') || 'Widget';
      // A widget this UI cannot render keeps its configuration; only title and size change.
      const config = kind ? { ...kind.config, ...(usesPeriod(kind) ? { period: value.period } : {}) } : undefined;
      if (value.id) {
        return dashboardApi.updateWidget(value.id, { title, ...(config ? { config } : {}), position: { ...editing!.position, w: value.width } });
      }
      return dashboardApi.createWidget({ widget_type: kind!.widget_type, title, config, position: { x: 0, y: nextRow(widgets.data || []), w: value.width, h: 3 } });
    },
    onSuccess: async (_data, value) => {
      await refresh();
      setForm(EMPTY_FORM);
      addToast(value.id ? 'Widget updated' : 'Widget added', 'success');
    },
    onError: failed('Widget not saved'),
  });

  const change = useMutation({
    mutationFn: async (updates: Array<{ widget_id: string; data: Record<string, unknown> }>) => {
      for (const u of updates) await dashboardApi.updateWidget(u.widget_id, u.data);
    },
    onError: failed('Widget not updated'),
    // Refresh even after a partial failure so the list shows what the server holds.
    onSettled: refresh,
  });

  const remove = useMutation({
    mutationFn: (id: string) => dashboardApi.deleteWidget(id),
    onSuccess: async (_d, id) => {
      await refresh();
      if (form.id === id) setForm(EMPTY_FORM);
      setDoomed(null);
      addToast('Widget deleted', 'success');
    },
    onError: (e) => {
      setDoomed(null);
      failed('Widget not deleted')(e);
    },
  });

  const blocked = form.id ? !allowed.update : !allowed.create;
  const own = (widgets.data || []).filter((w) => !w.shared);

  return (
    <Panel title="Widgets" icon={Plus}>
      <form
        className="an2-controls"
        onSubmit={(e) => {
          e.preventDefault();
          if (!blocked && (kind || form.id)) submit.mutate(form);
        }}
      >
        <label className="an2-control">
          Content
          <select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
            {editing && !widgetKind(editing) && <option value="">Keep current configuration</option>}
            {WIDGET_KINDS.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}
          </select>
        </label>
        <label className="an2-control">
          Title
          <input value={form.title} maxLength={80} placeholder="Defaults to the content name" onChange={(e) => setForm({ ...form, title: e.target.value })} />
        </label>
        <label className="an2-control">
          Width
          <select value={form.width} onChange={(e) => setForm({ ...form, width: Number(e.target.value) })}>
            {!WIDTHS.some((w) => w.value === form.width) && <option value={form.width}>{form.width} of 12</option>}
            {WIDTHS.map((w) => <option key={w.value} value={w.value}>{w.label}</option>)}
          </select>
        </label>
        {usesPeriod(kind) && (
          <label className="an2-control">
            Period
            <select value={form.period} onChange={(e) => setForm({ ...form, period: e.target.value as AnalyticsPeriod })}>
              {['7d', '30d', '90d', '1y'].map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </label>
        )}
        <button type="submit" className="an2-btn an2-btn-primary" disabled={blocked || submit.isPending || widgets.isError || widgets.isLoading}>
          {submit.isPending ? 'Saving...' : form.id ? 'Save widget' : 'Add widget'}
        </button>
        {form.id && <button type="button" className="an2-btn" onClick={() => setForm(EMPTY_FORM)}>Cancel edit</button>}
      </form>
      {blocked && <p className="an2-note">{form.id ? 'Editing a widget needs the scans:update permission.' : 'Adding widgets needs the scans:create permission.'}</p>}

      <div style={{ marginTop: 14 }}>
        <QueryState query={widgets}>
          {(list) =>
            !list.length ? (
              <EmptyState icon={LayoutGrid} text="You have no widgets yet. Add one above; it appears in the My widgets section." />
            ) : (
              <div className="an2-list">
                {list.map((w) => {
                  const index = own.findIndex((o) => o.widget_id === w.widget_id);
                  const shift = (delta: -1 | 1) =>
                    change.mutate(reorderWidgets(list, w.widget_id, delta).map((u) => ({ widget_id: u.widget_id, data: { position: u.position } })));
                  const locked = Boolean(w.shared) || change.isPending;
                  return (
                    <div className="an2-list-row" key={w.widget_id}>
                      <span className="grow">
                        {w.title}
                        <small>{widgetKind(w)?.label || `Unsupported type: ${w.widget_type}`} - {clampWidth(w.position.w)} of 12{w.shared ? ' - shared, read only' : ''}</small>
                      </span>
                      <Switch label={`Show ${w.title}`} checked={w.enabled} disabled={locked || !allowed.update} onChange={(v) => change.mutate([{ widget_id: w.widget_id, data: { enabled: v } }])} />
                      <button type="button" className="an2-btn" aria-label={`Move ${w.title} up`} disabled={locked || !allowed.update || index <= 0} onClick={() => shift(-1)}><ArrowUp size={13} aria-hidden /></button>
                      <button type="button" className="an2-btn" aria-label={`Move ${w.title} down`} disabled={locked || !allowed.update || index === own.length - 1} onClick={() => shift(1)}><ArrowDown size={13} aria-hidden /></button>
                      <button
                        type="button"
                        className="an2-btn"
                        disabled={Boolean(w.shared) || !allowed.update}
                        title={!allowed.update ? 'Needs scans:update' : undefined}
                        onClick={() =>
                          setForm({
                            id: w.widget_id,
                            kind: widgetKind(w)?.key || '',
                            title: w.title,
                            width: clampWidth(w.position.w),
                            period: (['7d', '30d', '90d', '1y'].includes(String(w.config.period)) ? w.config.period : '30d') as AnalyticsPeriod,
                          })
                        }
                      >
                        <Pencil size={13} aria-hidden /> Edit
                      </button>
                      <button type="button" className="an2-btn an2-btn-danger" disabled={Boolean(w.shared) || !allowed.remove} title={!allowed.remove ? 'Needs scans:delete' : undefined} onClick={() => setDoomed(w)}>
                        <Trash2 size={13} aria-hidden /> Delete
                      </button>
                    </div>
                  );
                })}
              </div>
            )
          }
        </QueryState>
      </div>
      {!allowed.remove && <p className="an2-note">Deleting widgets needs the scans:delete permission. You can hide a widget with its switch if you can update it.</p>}
      <ConfirmDialog
        open={Boolean(doomed)}
        title="Delete widget"
        confirmLabel="Delete"
        busy={remove.isPending}
        onCancel={() => setDoomed(null)}
        onConfirm={() => doomed && remove.mutate(doomed.widget_id)}
      >
        Delete &quot;{doomed?.title}&quot;? This cannot be undone.
      </ConfirmDialog>
    </Panel>
  );
}

export function DashboardCustomizer({ saved }: { saved: SectionState[] }) {
  return (
    <div className="ov-grid-2" style={{ alignItems: 'start' }}>
      <SectionEditor saved={saved} />
      <WidgetEditor />
    </div>
  );
}
