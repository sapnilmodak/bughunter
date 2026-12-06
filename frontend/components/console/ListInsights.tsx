'use client';

import { Activity, BarChart3, Layers } from 'lucide-react';
import { Panel } from './Panel';
import { RadialWheel, type WheelSegment } from './RadialWheel';
import { StatTile } from './StatTile';
import { SEVERITY_HEX } from '@/lib/theme/severity';

/** Fields worth charting, in priority order. The first two that exist with 2-8 distinct values are shown. */
const FIELDS = ['severity', 'confidence_tier', 'confidence', 'ecosystem', 'resource_type', 'language', 'status', 'state', 'risk_band', 'risk_level', 'verification_status', 'type', 'category', 'kind', 'method', 'role', 'level', 'platform', 'scan_mode', 'source', 'asset_type', 'action'];
const PALETTE = ['var(--accent)', 'var(--blue)', 'var(--violet)', 'var(--green)', 'var(--amber)', 'var(--gold)', 'var(--red)', 'var(--muted)'];
const STATUS_COLOR: Record<string, string> = { completed: 'var(--green)', success: 'var(--green)', active: 'var(--green)', running: 'var(--accent)', pending: 'var(--blue)', queued: 'var(--blue)', failed: 'var(--red)', error: 'var(--red)', cancelled: 'var(--muted)', inactive: 'var(--muted)' };

/** Every finding of a scan result, whatever the engine called its lists (findings, dockerfile_findings, k8s_findings, image_findings...). */
export function findingsOf(results: unknown): any[] {
  if (!results || typeof results !== 'object') return [];
  return Object.entries(results as Record<string, unknown>).filter(([k, v]) => /findings$/.test(k) && Array.isArray(v)).flatMap(([, v]) => v as any[]);
}

const label = (k: string) => k.replace(/_/g, ' ');
const asText = (v: unknown): string | null => (typeof v === 'string' && v.trim() && v.length <= 40 ? v.trim() : typeof v === 'boolean' ? String(v) : null);

function distribution(rows: any[], field: string): { id: string; value: number }[] | null {
  const counts = new Map<string, number>();
  for (const r of rows) {
    const t = r && typeof r === 'object' ? asText(r[field]) : null;
    if (t) counts.set(t, (counts.get(t) ?? 0) + 1);
  }
  const seen = [...counts.values()].reduce((a, b) => a + b, 0);
  if (counts.size < 2 || counts.size > 8 || seen < Math.max(2, rows.length * 0.5)) return null;     // too uniform, too noisy, or mostly missing
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([id, value]) => ({ id, value }));
}

const colourFor = (field: string, id: string, i: number): string => {
  if (field === 'severity' || field === 'risk_level') return SEVERITY_HEX[id.toLowerCase()] ?? PALETTE[i % PALETTE.length];
  return STATUS_COLOR[id.toLowerCase()] ?? PALETTE[i % PALETTE.length];
};

/**
 * Generic command-center strip for any list page: it looks at the rows the page already loaded, charts up to two categorical
 * fields as wheels (only when they genuinely vary) and shows total + top-value tiles. Renders nothing when there is nothing to say,
 * so it is safe to drop onto a page whose list is empty, small or not made of objects.
 */
export function ListInsights({ rows, label: noun = 'items' }: { rows: unknown; label?: string }) {
  const list = Array.isArray(rows) ? (rows as any[]) : [];
  if (list.length < 2) return null;
  const picked = FIELDS.map((f) => ({ f, d: distribution(list, f) })).filter((x) => x.d).slice(0, 2) as { f: string; d: { id: string; value: number }[] }[];
  if (!picked.length) return null;
  const wheels = picked.map(({ f, d }) => ({
    f, segments: d.map((x, i): WheelSegment => ({ id: x.id, label: x.id, value: x.value, color: colourFor(f, x.id, i) })),
  }));
  return (
    <Panel tone="accent" title={`${noun.charAt(0).toUpperCase()}${noun.slice(1)} at a glance`} icon={BarChart3} aside={<span>{list.length} {noun}</span>}>
      <div className="grid grid-cols-1 items-center gap-4 lg:grid-cols-[repeat(auto-fit,minmax(280px,1fr))]">
        {wheels.map(({ f, segments }) => (
          <div key={f}>
            <p className="cc-eyebrow mb-1 text-center">by {label(f)}</p>
            <RadialWheel segments={segments} centerValue={list.length} centerLabel={noun} height={260} />
          </div>
        ))}
        <div className="grid grid-cols-2 gap-3">
          <StatTile label="Total" value={list.length} icon={Layers} tone="accent" />
          {picked.map(({ f, d }, i) => (
            <StatTile key={f} label={`Most common ${label(f)}`} value={<span className="text-2xl capitalize">{d[0].id}</span>} icon={Activity} tone={i === 0 ? 'blue' : 'violet'} hint={`${d[0].value} of ${list.length}`} />
          ))}
        </div>
      </div>
    </Panel>
  );
}
