'use client';

import './overview.css';
import Link from 'next/link';
import { useEffect, useRef, useState, type ReactNode, type CSSProperties } from 'react';
import type { LucideIcon } from 'lucide-react';
import { Sparkline } from '@/components/console';
import { SEVERITY_HEX } from '@/lib/theme/severity';

export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;

/* ---------- helpers ---------- */

export function relTime(ts?: number | string | null): string {
  if (!ts) return '—';
  const ms = typeof ts === 'number' ? (ts < 1e12 ? ts * 1000 : ts) : Date.parse(ts);
  if (!Number.isFinite(ms)) return '—';
  const diff = Date.now() - ms;
  const m = Math.floor(diff / 60000);
  if (m < 1) return 'Just now';
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(diff / 3600000);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(diff / 86400000)}d ago`;
}

export function trendValue(t: any): number {
  if (t?.vulnerabilities && typeof t.vulnerabilities === 'object') {
    return Object.values(t.vulnerabilities).reduce((s: number, v: any) => s + (Number(v) || 0), 0);
  }
  return Number(t?.findings ?? t?.count ?? 0) || 0;
}

export function shortDate(d: unknown): string {
  const dt = new Date(String(d));
  return Number.isNaN(dt.getTime()) ? String(d ?? '') : dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

/** Percent change of the second half of a series versus the first half. */
export function halfDelta(series: number[]): { text: string; pct: number } | null {
  if (series.length < 4) return null;
  const mid = Math.floor(series.length / 2);
  const a = series.slice(0, mid).reduce((s, v) => s + v, 0);
  const b = series.slice(mid).reduce((s, v) => s + v, 0);
  if (a === 0) return b === 0 ? null : { text: 'new', pct: 100 };
  const pct = Math.round(((b - a) / a) * 100);
  return { text: `${pct > 0 ? '+' : ''}${pct}%`, pct };
}

/* ---------- atoms ---------- */

export function SevChip({ severity }: { severity?: string }) {
  const s = String(severity || 'info').toLowerCase();
  return (
    <span className="ov-chip" style={{ ['--chip' as string]: SEVERITY_HEX[s] || 'var(--muted)' } as CSSProperties}>
      {s}
    </span>
  );
}

export function StatusDot({ color, pulse }: { color: string; pulse?: boolean }) {
  return <span className={`ov-dot${pulse ? ' pulse' : ''}`} style={{ ['--dot' as string]: color } as CSSProperties} aria-hidden />;
}

export function Meter({ value, max, color }: { value: number; max: number; color?: string }) {
  const pct = max > 0 ? Math.max(2, Math.min(100, (value / max) * 100)) : 0;
  return (
    <div className="ov-meter" aria-hidden>
      <i style={{ width: `${value > 0 ? pct : 0}%`, ['--bar' as string]: color || 'var(--accent)' } as CSSProperties} />
    </div>
  );
}

export function EmptyState({ icon: Icon, text, href, action }: { icon: LucideIcon; text: string; href?: string; action?: string }) {
  return (
    <div className="ov-empty">
      <span className="ic"><Icon aria-hidden /></span>
      <span>{text}</span>
      {href && action ? <Link href={href}>{action}</Link> : null}
    </div>
  );
}

export function KpiCard({
  label, value, unit, icon: Icon, tone = 'var(--accent)', foot, delta, spark, href,
}: {
  label: string;
  value: ReactNode;
  unit?: string;
  icon?: LucideIcon;
  tone?: string;
  foot?: string;
  /** good: true = favourable (green), false = unfavourable (red), null = neutral. */
  delta?: { text: string; good: boolean | null } | null;
  spark?: number[];
  href?: string;
}) {
  const body = (
    <>
      <div className="ov-kpi-label">
        <span>{label}</span>
        {Icon ? <Icon style={{ color: tone }} aria-hidden /> : null}
      </div>
      <div className="ov-kpi-row">
        <div className="ov-kpi-value">
          {value}
          {unit ? <small>{unit}</small> : null}
        </div>
        {spark && spark.length > 1 ? <Sparkline data={spark} stroke={tone} width={84} height={28} /> : null}
      </div>
      <div className="ov-kpi-foot">
        {delta ? (
          <span className={`ov-delta ${delta.good === null ? 'flat' : delta.good ? 'good' : 'bad'}`}>{delta.text}</span>
        ) : null}
        {foot ? <span className="t" title={foot}>{foot}</span> : null}
      </div>
    </>
  );
  return href ? <Link href={href} className="ov-kpi">{body}</Link> : <div className="ov-kpi">{body}</div>;
}

/* ---------- charts ---------- */

/** Donut + legend table of severity counts. */
export function SeverityBreakdown({ counts, centerLabel = 'findings' }: { counts: Record<string, number>; centerLabel?: string }) {
  const rows = SEV_ORDER.map((s) => ({ s, v: Number(counts[s]) || 0 }));
  const total = rows.reduce((a, r) => a + r.v, 0);
  const R = 56, C = 2 * Math.PI * R;
  let offset = 0;
  return (
    <div className="ov-sev">
      <svg viewBox="0 0 148 148" width="148" height="148" role="img" aria-label={`${total} ${centerLabel} by severity`}>
        <circle cx="74" cy="74" r={R} fill="none" stroke="var(--border)" strokeWidth="16" />
        {rows.filter((r) => r.v > 0).map((r) => {
          const len = (r.v / total) * C;
          const el = (
            <circle key={r.s} cx="74" cy="74" r={R} fill="none" stroke={SEVERITY_HEX[r.s]} strokeWidth="16"
              strokeDasharray={`${Math.max(len - 1.5, 0.5)} ${C}`} strokeDashoffset={-offset} transform="rotate(-90 74 74)" />
          );
          offset += len;
          return el;
        })}
        <text x="74" y="74" textAnchor="middle" fontSize="26" fontWeight="600" fill="var(--text)" style={{ fontVariantNumeric: 'tabular-nums' }}>{total.toLocaleString()}</text>
        <text x="74" y="94" textAnchor="middle" fontSize="11" fill="var(--muted)">{centerLabel}</text>
      </svg>
      <div className="ov-legend">
        {rows.map((r) => (
          <div className="ov-legend-row" key={r.s} style={{ ['--sw' as string]: SEVERITY_HEX[r.s] } as CSSProperties}>
            <span className="sw" />
            <span className="l">{r.s}</span>
            <span className="n">{r.v.toLocaleString()}</span>
            <span className="p">{total ? Math.round((r.v / total) * 100) : 0}%</span>
          </div>
        ))}
      </div>
    </div>
  );
}

/** Responsive area/line chart with grid, axes and a hover read-out. */
export function TrendChart({ points, height = 240, color = 'var(--accent)', unit = 'findings' }: {
  points: { label: string; value: number }[]; height?: number; color?: string; unit?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(640);
  const [hover, setHover] = useState<number | null>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setW(Math.max(280, el.clientWidth)));
    ro.observe(el);
    setW(Math.max(280, el.clientWidth));
    return () => ro.disconnect();
  }, []);
  const padL = 36, padR = 10, padT = 10, padB = 24;
  const iw = w - padL - padR, ih = height - padT - padB;
  const max = Math.max(1, ...points.map((p) => p.value));
  const niceMax = (() => { const p = Math.pow(10, Math.floor(Math.log10(max))); const n = max / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; })();
  const x = (i: number) => padL + (points.length > 1 ? (i / (points.length - 1)) * iw : iw / 2);
  const y = (v: number) => padT + (1 - v / niceMax) * ih;
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`).join(' ');
  const area = points.length ? `${line} L${x(points.length - 1)},${padT + ih} L${x(0)},${padT + ih} Z` : '';
  const ticks = [0, 0.25, 0.5, 0.75, 1];
  const xi = points.length > 1 ? [0, Math.round((points.length - 1) / 3), Math.round(((points.length - 1) * 2) / 3), points.length - 1] : [0];
  const gid = useRef(`g${Math.random().toString(36).slice(2, 8)}`).current;
  const onMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * w;
    const i = Math.round(((px - padL) / iw) * (points.length - 1));
    setHover(Math.max(0, Math.min(points.length - 1, i)));
  };
  const hp = hover !== null ? points[hover] : null;
  return (
    <div className="ov-chart" ref={ref}>
      <svg width={w} height={height} viewBox={`0 0 ${w} ${height}`} onMouseMove={onMove} onMouseLeave={() => setHover(null)} role="img" aria-label={`Trend of ${unit} over time`}>
        <defs>
          <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor={color} stopOpacity="0.2" />
            <stop offset="1" stopColor={color} stopOpacity="0" />
          </linearGradient>
        </defs>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={padL} x2={w - padR} y1={y(t * niceMax)} y2={y(t * niceMax)} stroke="var(--border)" strokeDasharray={t === 0 ? undefined : '3 4'} />
            <text x={padL - 8} y={y(t * niceMax) + 3.5} textAnchor="end" fontSize="10.5" fill="var(--muted)">{Math.round(t * niceMax).toLocaleString()}</text>
          </g>
        ))}
        {Array.from(new Set(xi)).map((i) => points[i] && (
          <text key={i} x={x(i)} y={height - 6} textAnchor={i === 0 ? 'start' : i === points.length - 1 ? 'end' : 'middle'} fontSize="10.5" fill="var(--muted)">{points[i].label}</text>
        ))}
        {area && <path d={area} fill={`url(#${gid})`} />}
        <path d={line} fill="none" stroke={color} strokeWidth="1.75" strokeLinejoin="round" strokeLinecap="round" />
        {hp && hover !== null && (
          <g>
            <line x1={x(hover)} x2={x(hover)} y1={padT} y2={padT + ih} stroke="var(--border-strong)" />
            <circle cx={x(hover)} cy={y(hp.value)} r="4" fill="var(--surface)" stroke={color} strokeWidth="2" />
          </g>
        )}
      </svg>
      {hp && hover !== null && (
        <div className="ov-chart-tip" style={{ left: Math.min(Math.max(x(hover), 60), w - 60), top: Math.max(y(hp.value) - 10, 30) }}>
          {hp.label} · <b>{hp.value.toLocaleString()}</b> {unit}
        </div>
      )}
    </div>
  );
}

export function ChartSummary({ values, unit = 'findings' }: { values: number[]; unit?: string }) {
  if (!values.length) return null;
  const total = values.reduce((a, b) => a + b, 0);
  return (
    <div className="ov-chart-sum">
      <div><b>{total.toLocaleString()}</b>total {unit}</div>
      <div><b>{Math.round(total / values.length).toLocaleString()}</b>avg per day</div>
      <div><b>{Math.max(...values).toLocaleString()}</b>peak day</div>
    </div>
  );
}

/** Semicircle risk gauge on theme tokens. */
export function RiskMeter({ value }: { value: number }) {
  const v = Math.max(0, Math.min(100, value));
  const color = v >= 70 ? 'var(--red)' : v >= 40 ? 'var(--amber)' : 'var(--green)';
  const R = 80, cx = 100, cy = 100, L = Math.PI * R;
  const arc = `M${cx - R},${cy} A${R},${R} 0 0 1 ${cx + R},${cy}`;
  return (
    <svg viewBox="0 0 200 136" width="220" height="150" role="img" aria-label={`Risk score ${Math.round(v)} out of 100`}>
      <path d={arc} fill="none" stroke="var(--border)" strokeWidth="14" strokeLinecap="round" />
      <path d={arc} fill="none" stroke={color} strokeWidth="14" strokeLinecap="round" strokeDasharray={`${(v / 100) * L} ${L}`} style={{ transition: 'stroke-dasharray .4s ease' }} />
      <text x={cx} y={cy - 8} textAnchor="middle" fontSize="38" fontWeight="600" fill="var(--text)" style={{ fontVariantNumeric: 'tabular-nums' }}>{Math.round(v)}</text>
      <text x={cx} y={cy + 12} textAnchor="middle" fontSize="11" fill="var(--muted)">out of 100</text>
      <text x={cx - R} y={cy + 28} textAnchor="middle" fontSize="10" fill="var(--muted)">0</text>
      <text x={cx + R} y={cy + 28} textAnchor="middle" fontSize="10" fill="var(--muted)">100</text>
    </svg>
  );
}
