'use client';

/**
 * Renderers for the seven /charts/* endpoints. Used by the Analytics charts tab and by
 * dashboard chart widgets. Every label comes from scan data and is rendered as text only.
 */
import './analytics.css';
import { useState, type CSSProperties, type ReactNode } from 'react';
import { useQuery, type UseQueryResult } from '@tanstack/react-query';
import { AlertTriangle, BarChart3 } from 'lucide-react';
import { chartsApi, type TrendMetric } from '@/lib/api/charts';
import type { AnalyticsPeriod } from '@/lib/api/analytics';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { EmptyState, Meter, SeverityBreakdown, TrendChart, shortDate } from '@/components/overview';
import { SEVERITY_HEX } from '@/lib/theme/severity';
import {
  TIMELINE_SEVERITIES,
  aggregateEdges,
  errorText,
  flowLayout,
  heatMatrix,
  label,
  rank,
  timelineByDay,
  type Flow,
} from './logic';

/* ---------- shared states ---------- */

/** Loading, server-message error (with retry) and then the content. */
export function QueryState<T>({ query, children }: { query: UseQueryResult<T>; children: (data: T) => ReactNode }) {
  if (query.isLoading) {
    return (
      <div className="flex items-center justify-center py-12">
        <LoadingSpinner />
      </div>
    );
  }
  if (query.isError || query.data === undefined) {
    return (
      <div className="ov-empty" role="alert">
        <span className="ic"><AlertTriangle aria-hidden /></span>
        <span>{errorText(query.error)}</span>
        <button type="button" className="an2-btn" onClick={() => query.refetch()}>Retry</button>
      </div>
    );
  }
  return <>{children(query.data)}</>;
}

export function Note({ children }: { children: ReactNode }) {
  return <p className="an2-note">{children}</p>;
}

export function DataTable({ head, rows }: { head: string[]; rows: Array<Array<string | number>> }) {
  return (
    <details className="an2-details">
      <summary>Show data table ({rows.length} rows)</summary>
      <div className="ov-table-wrap">
        <table className="ov-table">
          <thead>
            <tr>{head.map((h, i) => <th key={h} className={i && typeof rows[0]?.[i] === 'number' ? 'num' : undefined}>{h}</th>)}</tr>
          </thead>
          <tbody>
            {rows.slice(0, 500).map((row, r) => (
              <tr key={r}>
                {row.map((cell, i) => (
                  <td key={i} className={typeof cell === 'number' ? 'num' : 'an2-wrap'}>{typeof cell === 'number' ? cell.toLocaleString() : cell}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > 500 && <Note>Showing the first 500 of {rows.length.toLocaleString()} rows.</Note>}
    </details>
  );
}

export function RankedBars({ rows, limit = 12, mono }: { rows: Array<{ label: string; value: number }>; limit?: number; mono?: boolean }) {
  const shown = rows.slice(0, limit);
  const max = Math.max(1, ...shown.map((r) => r.value));
  return (
    <>
      <div className="an2-bars">
        {shown.map((r) => (
          <div className="an2-bar-row" key={r.label} title={`${r.label}: ${r.value.toLocaleString()}`}>
            <span className={mono ? 'an2-bar-label ov-mono' : 'an2-bar-label'}>{r.label}</span>
            <Meter value={r.value} max={max} />
            <span className="n">{r.value.toLocaleString()}</span>
          </div>
        ))}
      </div>
      {rows.length > shown.length && <Note>{(rows.length - shown.length).toLocaleString()} more not shown.</Note>}
    </>
  );
}

const PERIOD_TEXT: Record<AnalyticsPeriod, string> = { '7d': 'last 7 days', '30d': 'last 30 days', '90d': 'last 90 days', '1y': 'last year' };

/* ---------- 1. vulnerability timeline (stacked per day) ---------- */

const stackColor = (key: string) => SEVERITY_HEX[key] || 'var(--muted)';

export function TimelineChart({ period, compact }: { period: AnalyticsPeriod; compact?: boolean }) {
  const query = useQuery({ queryKey: ['chart-timeline', period], queryFn: () => chartsApi.getVulnerabilityTimeline(period) });
  const [hover, setHover] = useState<number | null>(null);
  return (
    <QueryState query={query}>
      {(res) => {
        const days = timelineByDay(res.data || []);
        const max = Math.max(1, ...days.map((d) => d.total));
        if (!days.length) return <EmptyState icon={BarChart3} text={`No scans in the ${PERIOD_TEXT[period]}.`} href="/scans" action="Start a scan" />;
        const keys = [...TIMELINE_SEVERITIES, 'other' as const].filter((k) => days.some((d) => d.parts[k] > 0));
        const active = hover !== null ? days[hover] : null;
        return (
          <div>
            <div className="an2-legend">
              {keys.map((k) => (
                <span key={k}><i style={{ background: stackColor(k) }} />{k === 'other' ? 'unclassified' : k}</span>
              ))}
            </div>
            <div className="an2-columns" style={{ height: compact ? 130 : 220 }} onMouseLeave={() => setHover(null)}>
              {days.map((d, i) => (
                <button
                  key={d.day}
                  type="button"
                  className="an2-col"
                  onMouseEnter={() => setHover(i)}
                  onFocus={() => setHover(i)}
                  aria-label={`${d.day}: ${d.total} findings. ${keys.map((k) => `${k} ${d.parts[k]}`).join(', ')}`}
                >
                  <span className="an2-stack" style={{ height: `${(d.total / max) * 100}%` }}>
                    {keys.filter((k) => d.parts[k] > 0).map((k) => (
                      <i key={k} style={{ flexGrow: d.parts[k], background: stackColor(k) }} />
                    ))}
                  </span>
                </button>
              ))}
            </div>
            <div className="an2-axis">
              <span>{shortDate(days[0].day)}</span>
              <span>peak {max.toLocaleString()} per day</span>
              <span>{shortDate(days[days.length - 1].day)}</span>
            </div>
            <div className="an2-readout" aria-live="polite">
              {active
                ? `${shortDate(active.day)}: ${active.total.toLocaleString()} findings (${keys.filter((k) => active.parts[k] > 0).map((k) => `${k === 'other' ? 'unclassified' : k} ${active.parts[k]}`).join(', ') || 'none'})`
                : 'Hover or focus a day for its breakdown. Days without scans are not drawn.'}
            </div>
            {!compact && (
              <DataTable head={['Day', 'Total', ...keys]} rows={days.map((d) => [d.day, d.total, ...keys.map((k) => d.parts[k])])} />
            )}
          </div>
        );
      }}
    </QueryState>
  );
}

/* ---------- 2. severity pie ---------- */

export function SeverityPieChart({ scanId }: { scanId?: string }) {
  const query = useQuery({ queryKey: ['chart-severity-pie', scanId || 'all'], queryFn: () => chartsApi.getSeverityPie(scanId) });
  return (
    <QueryState query={query}>
      {(res) =>
        res.total === 0 ? (
          <EmptyState icon={BarChart3} text={scanId ? 'This scan has no findings to chart.' : 'No findings to chart.'} />
        ) : (
          <SeverityBreakdown counts={Object.fromEntries(res.data.map((s) => [s.label.toLowerCase(), s.value]))} />
        )
      }
    </QueryState>
  );
}

/* ---------- 3. trend line ---------- */

export function TrendLineChart({ metric, period, height = 240 }: { metric: TrendMetric; period: AnalyticsPeriod; height?: number }) {
  const query = useQuery({ queryKey: ['chart-trend', metric, period], queryFn: () => chartsApi.getTrendLine(metric, period) });
  return (
    <QueryState query={query}>
      {(res) =>
        res.data.length === 0 ? (
          <EmptyState icon={BarChart3} text={`No scans in the ${PERIOD_TEXT[period]}.`} />
        ) : (
          <>
            <TrendChart points={res.data.map((d) => ({ label: shortDate(d.date), value: d.value }))} height={height} unit={metric} />
            <DataTable head={['Day', metric]} rows={res.data.map((d) => [d.date, d.value])} />
          </>
        )
      }
    </QueryState>
  );
}

/* ---------- 4. heatmap ---------- */

export function HeatmapChart({ x, y }: { x: string; y: string }) {
  const query = useQuery({ queryKey: ['chart-heatmap', x, y], queryFn: () => chartsApi.getHeatmap(x, y) });
  return (
    <QueryState query={query}>
      {(res) => {
        if (!res.data.length) return <EmptyState icon={BarChart3} text="No findings to place on the heatmap." />;
        const m = heatMatrix(res.data);
        return (
          <>
            <div className="an2-scroll">
              <table className="an2-heat">
                <thead>
                  <tr>
                    <th scope="col">{y} \ {x}</th>
                    {m.columns.map((c) => <th key={c} scope="col" title={c}><span>{c}</span></th>)}
                  </tr>
                </thead>
                <tbody>
                  {m.rows.map((row, r) => (
                    <tr key={row}>
                      <th scope="row" title={row}><span>{row}</span></th>
                      {m.columns.map((column, c) => {
                        const v = m.values[r][c];
                        const strength = v && m.max ? 12 + Math.round((v / m.max) * 63) : 0;
                        return (
                          <td
                            key={column}
                            title={`${row} / ${column}: ${v.toLocaleString()}`}
                            style={{ background: v ? `color-mix(in srgb, var(--accent) ${strength}%, transparent)` : undefined } as CSSProperties}
                          >
                            {v ? v.toLocaleString() : ''}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Note>
              Darker means more findings (peak {m.max.toLocaleString()}). The server samples up to 100 scans.
              {m.hidden > 0 ? ` ${m.hidden} combinations outside the top ${m.columns.length} x ${m.rows.length} are only in the table.` : ''}
            </Note>
            <DataTable head={[x, y, 'Findings']} rows={res.data.map((d) => [d.x, d.y, d.value])} />
          </>
        );
      }}
    </QueryState>
  );
}

/* ---------- 5 and 6. two-column flow diagrams ---------- */

function FlowSvg({ flow, leftTitle, rightTitle }: { flow: Flow; leftTitle: string; rightTitle: string }) {
  const [focus, setFocus] = useState<string | null>(null);
  const W = 900;
  const barW = 10;
  const leftX = 250;
  const rightX = W - 250 - barW;
  const gap = 12;
  const rowsMax = Math.max(flow.sources.length, flow.targets.length);
  const H = Math.max(260, rowsMax * 38);
  const unit = Math.max(0, (H - gap * (rowsMax - 1)) / Math.max(1, flow.total));
  const place = (nodes: Flow['sources']) => {
    let y = 0;
    return new Map(
      nodes.map((n) => {
        const h = Math.max(2, n.value * unit);
        const entry = { y, h, value: n.value };
        y += h + gap;
        return [n.label, entry] as const;
      }),
    );
  };
  const left = place(flow.sources);
  const right = place(flow.targets);
  const leftUsed = new Map<string, number>();
  const rightUsed = new Map<string, number>();
  const height = Math.max(H, ...Array.from(left.values()).concat(Array.from(right.values())).map((n) => n.y + n.h)) + 4;
  const clip = (s: string) => (s.length > 34 ? `...${s.slice(-31)}` : s);
  return (
    <div className="an2-scroll">
      <div className="an2-flow-head"><span>{leftTitle}</span><span>{rightTitle}</span></div>
      <svg viewBox={`0 0 ${W} ${height}`} className="an2-flow" role="img" aria-label={`Flow from ${leftTitle} to ${rightTitle}; values are in the table below`}>
        {flow.links.map((l) => {
          const s = left.get(l.source)!;
          const t = right.get(l.target)!;
          const thickness = Math.max(1, l.value * unit);
          const y1 = s.y + (leftUsed.get(l.source) || 0) + thickness / 2;
          const y2 = t.y + (rightUsed.get(l.target) || 0) + thickness / 2;
          leftUsed.set(l.source, (leftUsed.get(l.source) || 0) + l.value * unit);
          rightUsed.set(l.target, (rightUsed.get(l.target) || 0) + l.value * unit);
          const x1 = leftX + barW;
          const mid = (x1 + rightX) / 2;
          const dim = focus !== null && focus !== `s:${l.source}` && focus !== `t:${l.target}`;
          return (
            <path
              key={JSON.stringify([l.source, l.target])}
              d={`M${x1},${y1} C${mid},${y1} ${mid},${y2} ${rightX},${y2}`}
              fill="none"
              stroke="var(--accent)"
              strokeOpacity={dim ? 0.06 : focus ? 0.55 : 0.25}
              strokeWidth={thickness}
            >
              <title>{`${l.source} to ${l.target}: ${l.value}`}</title>
            </path>
          );
        })}
        {([['s', flow.sources, left], ['t', flow.targets, right]] as const).map(([side, nodes, map]) =>
          nodes.map((n) => {
            const p = map.get(n.label)!;
            const isLeft = side === 's';
            return (
              <g key={`${side}:${n.label}`} onMouseEnter={() => setFocus(`${side}:${n.label}`)} onMouseLeave={() => setFocus(null)}>
                <title>{`${n.label}: ${n.value}`}</title>
                <rect x={isLeft ? leftX : rightX} y={p.y} width={barW} height={p.h} rx="2" fill="var(--accent)" />
                <text x={isLeft ? leftX - 8 : rightX + barW + 8} y={p.y + p.h / 2 + 4} textAnchor={isLeft ? 'end' : 'start'} fontSize="12" fill="var(--text)">
                  {clip(n.label)} ({n.value.toLocaleString()})
                </text>
              </g>
            );
          }),
        )}
      </svg>
    </div>
  );
}

export function SankeyChart({ source, target }: { source: string; target: string }) {
  const query = useQuery({ queryKey: ['chart-sankey', source, target], queryFn: () => chartsApi.getSankey(source, target) });
  return (
    <QueryState query={query}>
      {(res) =>
        !res.links.length ? (
          <EmptyState icon={BarChart3} text="No findings to draw a flow from." />
        ) : (
          <>
            <FlowSvg flow={flowLayout(res.links)} leftTitle={source} rightTitle={target} />
            <Note>Band width is the number of findings. The 8 busiest values per side are drawn, the rest are grouped as Other. The server samples up to 50 scans.</Note>
            <DataTable head={[source, target, 'Findings']} rows={res.links.map((l) => [l.source, l.target, l.value])} />
          </>
        )
      }
    </QueryState>
  );
}

export function NetworkChart({ entity }: { entity: 'findings' | 'scans' }) {
  const query = useQuery({ queryKey: ['chart-network', entity], queryFn: () => chartsApi.getNetworkGraph(entity) });
  return (
    <QueryState query={query}>
      {(res) => {
        if (!res.nodes.length) return <EmptyState icon={BarChart3} text={entity === 'scans' ? 'No scans to show.' : 'No findings to connect.'} />;
        if (entity === 'scans') {
          const states = res.nodes.reduce<Record<string, number>>((acc, n) => {
            acc[n.group] = (acc[n.group] || 0) + 1;
            return acc;
          }, {});
          return (
            <>
              <RankedBars rows={rank(states)} />
              <Note>The server returns scan nodes without any relationships between them, so no graph is drawn. Scans are grouped by state.</Note>
              <DataTable head={['Scan', 'Target', 'State']} rows={res.nodes.map((n) => [label(n.id), label(n.label), n.group])} />
            </>
          );
        }
        const links = aggregateEdges(res.edges);
        return (
          <>
            <FlowSvg flow={flowLayout(links)} leftTitle="endpoint" rightTitle="vulnerability" />
            <Note>
              {res.nodes.filter((n) => n.group !== 'vulnerability').length.toLocaleString()} endpoint nodes and {links.length.toLocaleString()} distinct connections, from up to 20 scans and 100 findings each. Hover a node to isolate its connections.
            </Note>
            <DataTable head={['Endpoint', 'Vulnerability', 'Findings']} rows={links.map((l) => [l.source, l.target, l.value])} />
          </>
        );
      }}
    </QueryState>
  );
}

/* ---------- 7. custom ---------- */

export function CustomChart({ type }: { type: 'line' | 'bar' }) {
  const query = useQuery({ queryKey: ['chart-custom', type], queryFn: () => chartsApi.getCustomChart(type) });
  return (
    <QueryState query={query}>
      {(res) => {
        if (!res.data.length) return <EmptyState icon={BarChart3} text="No scans to chart." />;
        if (type === 'bar') {
          const rows = res.data.map((d) => ({ label: label(d.label), value: Number(d.value) || 0 }));
          return (
            <>
              <RankedBars rows={rows} />
              <DataTable head={['Scan state', 'Scans']} rows={rows.map((r) => [r.label, r.value])} />
            </>
          );
        }
        const points = [...res.data]
          .sort((a, b) => Number(a.x) - Number(b.x))
          .map((d) => ({ stamp: new Date(Number(d.x) * 1000), value: Number(d.y) || 0 }));
        return (
          <>
            <TrendChart points={points.map((p) => ({ label: shortDate(p.stamp.toISOString()), value: p.value }))} height={240} />
            <Note>One point per scan, in creation order (spacing is not proportional to time). The server samples up to 100 scans.</Note>
            <DataTable head={['Scan created', 'Findings']} rows={points.map((p) => [p.stamp.toLocaleString(), p.value])} />
          </>
        );
      }}
    </QueryState>
  );
}
