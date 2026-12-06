'use client';

import { useId, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GitCompare, TrendingUp } from 'lucide-react';
import { Panel, StatTile } from '@/components/console';
import { ssdlcApi, type BriefFinding, type SSDLCWorkspace, type TrendPoint } from '@/lib/api/ssdlc';
import { SEVERITY_COLOR, formatTime, humanize, inputClass } from './helpers';

const W = 320;
const H = 96;
const PAD = { l: 30, r: 8, t: 8, b: 18 };

function LineChart({
  points,
  pick,
  color,
  label,
  fixedMax,
  suffix = '',
}: {
  points: TrendPoint[];
  pick: (p: TrendPoint) => number;
  color: string;
  label: string;
  fixedMax?: number;
  suffix?: string;
}) {
  const gid = useId();
  const values = points.map(pick);
  const max = fixedMax ?? Math.max(1, ...values);
  const t0 = points[0].t;
  const span = Math.max(1, points[points.length - 1].t - t0);
  const x = (t: number) => PAD.l + ((t - t0) / span) * (W - PAD.l - PAD.r);
  const y = (v: number) => PAD.t + (1 - v / max) * (H - PAD.t - PAD.b);
  // Step line: a count holds its value until the next event changes it.
  const path = points.map((p, i) => {
    const px = x(p.t), py = y(pick(p));
    return i === 0 ? `M${px},${py}` : `L${px},${y(pick(points[i - 1]))} L${px},${py}`;
  }).join(' ');
  const last = points[points.length - 1];
  const area = `${path} L${x(last.t)},${H - PAD.b} L${x(t0)},${H - PAD.b} Z`;
  const latest = pick(last);

  return (
    <figure className="rounded bg-veil/5 p-3">
      <figcaption className="mb-1 flex items-baseline justify-between text-xs text-text-secondary">
        <span>{label}</span>
        <b className="text-base text-text-primary">{latest}{suffix}</b>
      </figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${label}: ${values[0]}${suffix} to ${latest}${suffix} across ${points.length} events`} className="w-full">
        <defs>
          <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.28" />
            <stop offset="100%" stopColor={color} stopOpacity="0" />
          </linearGradient>
        </defs>
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line x1={PAD.l} x2={W - PAD.r} y1={y(max * f)} y2={y(max * f)} stroke="var(--border)" strokeWidth="1" strokeDasharray="2 3" />
            <text x={PAD.l - 4} y={y(max * f) + 3} textAnchor="end" fontSize="8" fill="var(--muted)">{Math.round(max * f)}</text>
          </g>
        ))}
        <path d={area} fill={`url(#${gid})`} />
        <path d={path} fill="none" stroke={color} strokeWidth="1.75" strokeLinejoin="round" />
        <circle cx={x(last.t)} cy={y(latest)} r="3" fill={color} />
        <text x={PAD.l} y={H - 4} fontSize="8" fill="var(--muted)">{new Date(t0 * 1000).toLocaleDateString()}</text>
        <text x={W - PAD.r} y={H - 4} fontSize="8" textAnchor="end" fill="var(--muted)">{new Date(last.t * 1000).toLocaleDateString()}</text>
      </svg>
    </figure>
  );
}

function FindingList({ title, items, empty }: { title: string; items: BriefFinding[]; empty: string }) {
  return (
    <div>
      <p className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-text-secondary">{title} ({items.length})</p>
      {items.length ? (
        <ul className="space-y-1">
          {items.slice(0, 8).map((f, i) => (
            <li key={`${f.title}-${i}`} className="flex items-center gap-2 rounded bg-veil/5 px-2.5 py-1.5 text-xs">
              <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: SEVERITY_COLOR[f.severity] }} aria-hidden />
              <span className="uppercase text-text-secondary">{f.severity}</span>
              <span className="truncate text-text-primary" title={f.title}>{f.title}</span>
            </li>
          ))}
          {items.length > 8 && <li className="text-xs text-text-secondary">…and {items.length - 8} more</li>}
        </ul>
      ) : (
        <p className="text-xs text-text-secondary">{empty}</p>
      )}
    </div>
  );
}

/** Release-over-release view: this workspace's history plus a diff against another workspace. */
export function TrendPanel({
  ws,
  workspaces,
  dataVersion,
}: {
  ws: SSDLCWorkspace;
  workspaces: SSDLCWorkspace[];
  dataVersion?: number;
}) {
  const candidates = useMemo(() => workspaces.filter((w) => w.id !== ws.id), [workspaces, ws.id]);
  const [baseId, setBaseId] = useState<string>('');

  const trend = useQuery({
    queryKey: ['ssdlc-trend', ws.id, dataVersion],
    queryFn: () => ssdlcApi.trend(ws.id),
  });
  const compare = useQuery({
    queryKey: ['ssdlc-compare', baseId, ws.id, dataVersion],
    queryFn: () => ssdlcApi.compare(baseId, ws.id),
    enabled: !!baseId,
  });

  const points = trend.data?.points ?? [];
  const delta = compare.data?.coverage_delta ?? 0;

  return (
    <div className="space-y-4">
      <Panel title="Assurance trend" icon={TrendingUp} subtitle="Rebuilt from recorded evidence and finding events">
        {trend.isLoading && <p className="text-sm text-text-secondary">Loading history…</p>}
        {trend.isError && <p className="text-sm text-red-700 dark:text-red-300">Trend unavailable.</p>}
        {!trend.isLoading && points.length < 2 && (
          <p className="text-sm text-text-secondary">A trend appears after at least two recorded events (evidence or findings).</p>
        )}
        {points.length >= 2 && (
          <div className="grid gap-3 md:grid-cols-3">
            <LineChart points={points} pick={(p) => p.coverage_percent} color="var(--green)" label="Control coverage" fixedMax={100} suffix="%" />
            <LineChart points={points} pick={(p) => p.open_findings} color="var(--amber)" label="Open findings" />
            <LineChart points={points} pick={(p) => p.blocking_findings} color="var(--red)" label="Critical / high open" />
          </div>
        )}
      </Panel>

      <Panel title="Compare releases" icon={GitCompare} subtitle={`Baseline → ${ws.name}${ws.release_name ? ` (${ws.release_name})` : ''}`}>
        {candidates.length === 0 ? (
          <p className="text-sm text-text-secondary">Create a second workspace (for example the previous release) to compare against.</p>
        ) : (
          <select value={baseId} onChange={(e) => setBaseId(e.target.value)} className={inputClass} aria-label="Baseline workspace">
            <option value="">Choose a baseline workspace…</option>
            {candidates.map((w) => (
              <option key={w.id} value={w.id}>{w.name}{w.release_name ? ` · ${w.release_name}` : ''}</option>
            ))}
          </select>
        )}
        {compare.isError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">Comparison failed.</p>}
        {compare.data && (
          <div className="mt-4 space-y-4">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <StatTile label="Coverage change" value={`${delta > 0 ? '+' : ''}${delta} pts`} tone={delta > 0 ? 'green' : delta < 0 ? 'red' : 'neutral'} hint={`${compare.data.base.coverage_percent}% → ${compare.data.head.coverage_percent}%`} />
              <StatTile label="New findings" value={compare.data.findings.counts.new} tone={compare.data.findings.counts.new ? 'red' : 'neutral'} />
              <StatTile label="Resolved" value={compare.data.findings.counts.resolved} tone="green" />
              <StatTile label="Carried over" value={compare.data.findings.counts.persisting} tone={compare.data.findings.counts.persisting ? 'amber' : 'neutral'} />
            </div>
            <div className="grid gap-4 lg:grid-cols-3">
              <FindingList title="New" items={compare.data.findings.new} empty="Nothing new since the baseline." />
              <FindingList title="Resolved" items={compare.data.findings.resolved} empty="No baseline findings resolved yet." />
              <FindingList title="Carried over" items={compare.data.findings.persisting} empty="No findings carried over." />
            </div>
            {compare.data.controls_changed.length > 0 && (
              <div>
                <p className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-text-secondary">Control changes</p>
                <ul className="grid gap-1 md:grid-cols-2">
                  {compare.data.controls_changed.map((c) => (
                    <li key={c.control} className="rounded bg-veil/5 px-2.5 py-1.5 text-xs text-text-secondary">
                      <span className="capitalize text-text-primary">{humanize(c.control.replace(':', ' › '))}</span>: {c.from} → <b className={c.to === 'passed' ? 'text-green-700 dark:text-green-300' : 'text-text-primary'}>{c.to}</b>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {(compare.data.findings.unidentified?.length ?? 0) > 0 && (
              <p className="text-xs text-amber-700 dark:text-amber-300">
                {compare.data.findings.unidentified!.length} open finding(s) have no recorded identity and are left out of this comparison. Re-attach their originating scan to identify them.
              </p>
            )}
            <p className="text-xs text-text-secondary/80">Findings are matched by identity (package and advisory for dependencies), otherwise by title and source. Generated {formatTime(Date.now() / 1000)}.</p>
          </div>
        )}
      </Panel>
    </div>
  );
}
