'use client';

/** Small building blocks shared by the purple team screens: queries with honest loading/error/empty states, tables, forms and actions. */
import { ReactNode, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Badge, Empty, ErrorBox, usePermissions } from '@/components/features/platform-audit/shared';
import { btn, errMsg, fmt, inputCls } from '@/components/features/campaigns/common';
import { PURPLE_PERMISSIONS, Query, Row, purpleOps } from '@/lib/api/purple-ops';
import { useUIStore } from '@/lib/store/uiStore';

export { Badge, Empty, ErrorBox, btn, errMsg, fmt, inputCls };

export function usePurple() {
  const p = usePermissions();
  return { canWrite: p.has(PURPLE_PERMISSIONS.write), canAdmin: p.has(PURPLE_PERMISSIONS.admin) };
}

export function useGet<T = Row>(ws: string, path: string | null, q: Query = {}) {
  return useQuery({ queryKey: ['px', ws, path, q], queryFn: () => purpleOps.get<T>(ws, path as string, q), enabled: !!ws && !!path, retry: false });
}

export function Loaded({ q, children }: { q: { isLoading: boolean; error: unknown; data?: any; refetch: () => void }; children: (data: any) => ReactNode }) {
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error) return <ErrorBox error={new Error(errMsg(q.error))} onRetry={() => q.refetch()} />;
  return q.data === undefined ? null : <>{children(q.data)}</>;
}

/** A server action: refreshes every purple team query afterwards and shows the server's own refusal text. */
export function useAction(onDone?: (r: any) => void) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  return useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['px'] }); toast('Done', 'success'); onDone?.(r); },
    // a refused action can still change server state (connector health, POLICY_BLOCKED), so refresh then too
    onError: (e) => { qc.invalidateQueries({ queryKey: ['px'] }); toast(errMsg(e), 'error'); },
  });
}

const TONES: Record<string, string> = {};
for (const k of ['DETECTED', 'PREVENTED', 'RESPONDED', 'OBSERVED', 'COMPLETED', 'DETECTION_VALIDATED', 'PREVENTION_VALIDATED', 'validated_coverage', 'healthy', 'verified', 'verified_fixed', 'approved', 'tested', 'monitoring', 'active', 'valid', 'accepted']) TONES[k] = 'text-emerald-300 border-emerald-400/40';
for (const k of ['NOT_DETECTED', 'NOT_PREVENTED', 'NOT_RESPONDED', 'NOT_OBSERVED', 'FAILED', 'VALIDATION_FAILED', 'POLICY_BLOCKED', 'detection_gap', 'unreachable', 'invalid', 'rejected', 'high', 'critical', 'denied']) TONES[k] = 'text-red-300 border-red-400/40';
for (const k of ['PARTIAL', 'PARTIALLY_DETECTED', 'PARTIALLY_VALIDATED', 'INCONCLUSIVE', 'STALE_VALIDATION', 'SOURCE_UNAVAILABLE', 'RESPONSE_DELAYED', 'RUNNING', 'degraded', 'candidate', 'open', 'draft', 'review_required', 'pending_approval', 'probable', 'insufficient_telemetry', 'requires_assessment', 'attested_unverified', 'medium']) TONES[k] = 'text-amber-300 border-amber-400/40';

export const Status = ({ v }: { v?: string | null }) => (v ? <Badge tone={TONES[v]}>{v.replace(/_/g, ' ')}</Badge> : <span className="text-text-secondary">not available</span>);

export function Table({ rows, cols, onSelect, selected, rowKey, empty = 'Nothing recorded yet.' }: { rows?: Row[]; cols: [string, (r: Row) => ReactNode][]; onSelect?: (r: Row) => void; selected?: string | null; rowKey: string; empty?: string }) {
  if (!rows?.length) return <Empty>{empty}</Empty>;
  return (
    <div className="max-w-full overflow-x-auto">
      <table className="w-full text-sm">
        <thead><tr className="text-left text-xs uppercase text-text-secondary">{cols.map(([h]) => <th key={h} className="px-2 py-1">{h}</th>)}{onSelect && <th className="px-2 py-1"><span className="sr-only">Open</span></th>}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={String(r[rowKey] ?? i)} className={`border-t border-veil/10 ${selected && selected === r[rowKey] ? 'bg-veil/5' : ''}`}>
              {cols.map(([h, f]) => <td key={h} className="px-2 py-1 align-top">{f(r)}</td>)}
              {onSelect && <td className="px-2 py-1 text-right"><button type="button" className="text-xs text-accent hover:underline" onClick={() => onSelect(r)}>Open</button></td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export interface FieldSpec { name: string; label: string; type?: 'text' | 'textarea' | 'select' | 'multi' | 'number' | 'json' | 'password' | 'checkbox' | 'list' | 'datetime'; options?: (string | [string, string])[]; required?: boolean; initial?: string; rows?: number }

/** `multi` keeps its selection as newline separated values. */

/** Declarative form. `list` splits on commas or new lines; `json` must parse; empty optional values are omitted. */
export function Form({ fields, submit, run, disabled, why, onDone }: { fields: FieldSpec[]; submit: string; run: (values: Row) => Promise<unknown>; disabled?: boolean; why?: string; onDone?: (r: any) => void }) {
  const [v, setV] = useState<Record<string, string>>(() => Object.fromEntries(fields.map((f) => [f.name, f.initial ?? ''])));
  const [problem, setProblem] = useState('');
  const action = useAction(onDone);
  const go = () => {
    const out: Row = {};
    for (const f of fields) {
      const raw = (v[f.name] ?? '').trim();
      if (f.type === 'checkbox') { out[f.name] = raw === 'true'; continue; }
      if (!raw) { if (f.required) return setProblem(`${f.label} is required`); continue; }
      if (f.type === 'number') { if (Number.isNaN(Number(raw))) return setProblem(`${f.label} must be a number`); out[f.name] = Number(raw); }
      else if (f.type === 'json') { try { out[f.name] = JSON.parse(raw); } catch { return setProblem(`${f.label} is not valid JSON`); } }
      else if (f.type === 'list' || f.type === 'multi') out[f.name] = raw.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
      else if (f.type === 'datetime') { const t = new Date(raw).getTime(); if (Number.isNaN(t)) return setProblem(`${f.label} is not a date and time`); out[f.name] = Math.floor(t / 1000); }
      else out[f.name] = raw;
    }
    setProblem('');
    action.mutate(() => run(out));
  };
  return (
    <div className="mt-2 space-y-2">
      {fields.map((f) => {
        const common = { 'aria-label': f.label, value: v[f.name] ?? '', className: `${inputCls} mt-1 w-full` };
        const set = (value: string) => setV((s) => ({ ...s, [f.name]: value }));
        return (
          <label key={f.name} className="block text-xs text-text-secondary">
            {f.label}{f.required ? ' *' : ''}
            {f.type === 'textarea' || f.type === 'json' ? <textarea {...common} rows={f.rows ?? 4} className={`${common.className} font-mono`} onChange={(e) => set(e.target.value)} />
              : f.type === 'select' ? <select {...common} onChange={(e) => set(e.target.value)}><option value="">Select</option>{(f.options ?? []).map((o) => { const [val, label] = Array.isArray(o) ? o : [o, o]; return <option key={val} value={val}>{label}</option>; })}</select>
              : f.type === 'multi' ? ((f.options ?? []).length ? <select {...common} multiple size={Math.min(6, Math.max(3, (f.options ?? []).length))} value={(v[f.name] ?? '').split('\n').filter(Boolean)} onChange={(e) => set(Array.from(e.target.selectedOptions, (o) => o.value).join('\n'))}>{(f.options ?? []).map((o) => { const [val, label] = Array.isArray(o) ? o : [o, o]; return <option key={val} value={val}>{label}</option>; })}</select> : <span className="mt-1 block">nothing to choose from yet</span>)
              : f.type === 'checkbox' ? <input type="checkbox" aria-label={f.label} checked={v[f.name] === 'true'} className="ml-2" onChange={(e) => set(String(e.target.checked))} />
              : <input {...common} type={f.type === 'password' ? 'password' : f.type === 'datetime' ? 'datetime-local' : 'text'} autoComplete="off" onChange={(e) => set(e.target.value)} />}
          </label>
        );
      })}
      {problem && <p role="alert" className="text-xs text-red-300">{problem}</p>}
      {disabled && why && <p className="text-xs text-text-secondary">{why}</p>}
      <button type="button" className={btn} disabled={disabled || action.isPending} onClick={go}>{submit}</button>
    </div>
  );
}

/** `confirm` asks the person before a destructive or high-impact action; declining sends nothing. */
export function Action({ label, run, disabled, onDone, confirm }: { label: string; run: () => Promise<unknown>; disabled?: boolean; onDone?: (r: any) => void; confirm?: string }) {
  const a = useAction(onDone);
  return <button type="button" className={btn} disabled={disabled || a.isPending} onClick={() => { if (!confirm || window.confirm(confirm)) a.mutate(run); }}>{label}</button>;
}

type Option = [string, string];

/** Choices for pickers, read from the same APIs the screens use. */
export function useOptions(ws: string) {
  const controls = useGet(ws, 'controls', { limit: 500 });
  const scenarios = useGet(ws, 'validation-scenarios', { status: 'approved', limit: 500 });
  const rules = useGet(ws, 'rules', { limit: 500 });
  const connectors = useGet(ws, 'connectors');
  const assets = useQuery({ queryKey: ['px', ws, 'assets'], queryFn: () => purpleOps.assets(ws), enabled: !!ws, retry: false });
  return {
    controls: (controls.data?.items ?? []).map((c: Row) => [c.control_id, c.name] as Option),
    scenarios: (scenarios.data?.items ?? []).map((s: Row) => [s.scenario_id, `${s.name} v${s.version}`] as Option),
    rules: (rules.data?.items ?? []).map((r: Row) => [r.rule_id, r.name] as Option),
    connectors: (connectors.data?.items ?? []).map((c: Row) => [c.connector_id, `${c.name} (${c.kind})`] as Option),
    assets: (assets.data?.items ?? []).map((a: Row) => [a.asset_id, `${a.display_name} (${a.asset_type})`] as Option),
  };
}

/** A line chart with its data repeated as a table for readers who cannot use the picture. Missing values leave a gap; they are never drawn as zero. */
export function Trend({ title, points, series, unit = '' }: { title: string; points: { at: number; values: (number | null | undefined)[] }[]; series: string[]; unit?: string }) {
  if (points.length < 2) return <Empty>{title}: at least two measurements are needed to show a trend.</Empty>;
  const W = 640, Hh = 180, P = 28;
  const colors = ['#34d399', '#38bdf8', '#fbbf24', '#f87171'];
  const max = Math.max(1, ...points.flatMap((p) => p.values.map((v) => v ?? 0)));
  const x = (i: number) => P + (i * (W - 2 * P)) / (points.length - 1);
  const y = (v: number) => Hh - P - (v / max) * (Hh - 2 * P);
  return (
    <figure className="mt-2">
      <figcaption className="flex flex-wrap gap-3 text-xs">{title}{series.map((s, k) => <span key={s} style={{ color: colors[k % colors.length] }}>● {s}</span>)}</figcaption>
      <svg viewBox={`0 0 ${W} ${Hh}`} role="img" aria-label={`${title}: ${series.join(', ')} over ${points.length} measurements`} className="w-full">
        <line x1={P} y1={Hh - P} x2={W - P} y2={Hh - P} stroke="currentColor" opacity="0.25" /><line x1={P} y1={P} x2={P} y2={Hh - P} stroke="currentColor" opacity="0.25" />
        <text x={2} y={P} fontSize="10" fill="currentColor">{max}{unit}</text><text x={2} y={Hh - P} fontSize="10" fill="currentColor">0</text>
        {series.map((s, k) => points.map((p, i) => { const v = p.values[k]; if (v === null || v === undefined) return null; const prev = i > 0 ? points[i - 1].values[k] : null;
          return <g key={`${s}-${i}`}>{prev !== null && prev !== undefined && <line x1={x(i - 1)} y1={y(prev)} x2={x(i)} y2={y(v)} stroke={colors[k % colors.length]} strokeWidth="2" />}<circle cx={x(i)} cy={y(v)} r="3" fill={colors[k % colors.length]}><title>{`${s} ${v}${unit} on ${fmt(p.at)}`}</title></circle></g>; }))}
      </svg>
      <details className="text-xs"><summary>Data</summary><Table rowKey="at" rows={points.map((p) => ({ at: p.at, ...Object.fromEntries(series.map((s, k) => [s, p.values[k]])) }))} cols={[['When', (r) => fmt(r.at)], ...series.map((s) => [s, (r: Row) => (r[s] ?? 'unavailable')] as [string, (r: Row) => ReactNode])]} /></details>
    </figure>
  );
}

export const H = ({ children }: { children: ReactNode }) => <h3 className="mt-4 text-xs font-semibold uppercase tracking-wide text-text-secondary">{children}</h3>;
export const Code = ({ value }: { value: unknown }) => <pre className="max-h-80 overflow-auto rounded border border-veil/15 p-2 text-xs">{typeof value === 'string' ? value : JSON.stringify(value, null, 2)}</pre>;
export const pct = (m?: Row) => (m?.rate === null || m?.rate === undefined ? 'no conclusive result' : `${m.rate}% (${m.succeeded}/${m.conclusive})`);
export const secs = (m?: Row) => (m?.seconds === null || m?.seconds === undefined ? 'unavailable' : `${m.seconds} s`);

export const Split = ({ list, detail }: { list: ReactNode; detail: ReactNode }) => <div className="grid gap-4 xl:grid-cols-2"><div className="min-w-0 space-y-4">{list}</div><div className="min-w-0 space-y-4">{detail}</div></div>;

const HIGHLIGHT = /(#[^\n]*|\/\/[^\n]*)|("(?:\\.|[^"\\\n])*"|'[^'\n]*')|\b(title|logsource|detection|condition|level|tags|status|rule|meta|strings|alert|drop|msg|sid|rev|content|and|or|not)\b|(\b\d+\b)/g;

/** Read-only highlighted view of rule text (Sigma, YARA, Suricata, query). Text is rendered as React nodes, never as HTML. */
export function Highlighted({ text }: { text: string }) {
  const out: ReactNode[] = [];
  let at = 0;
  for (const m of Array.from(text.matchAll(HIGHLIGHT))) {
    const i = m.index ?? 0;
    out.push(text.slice(at, i), <span key={i} className={m[1] ? 'text-slate-400' : m[2] ? 'text-emerald-300' : m[3] ? 'text-cyan-300' : 'text-amber-300'}>{m[0]}</span>);
    at = i + m[0].length;
  }
  out.push(text.slice(at));
  return <pre aria-label="Rule content" className="max-h-96 overflow-auto rounded border border-veil/15 p-2 text-xs">{out}</pre>;
}
