'use client';

import { ConsoleHeader, StepRibbon } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GitBranch, Network, Search, ShieldAlert } from 'lucide-react';
import { attackGraphApi, type AttackGraphNode } from '@/lib/api/attack-graph';
import {
  Card,
  Chips,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  SearchBox,
  SeverityChip,
  StripCell,
  StripSkeleton,
  Tag,
  TableSkeleton,
  ZoomControls,
  errMsg,
  normSeverity,
} from '@/components/features/analysis-kit';

const SOURCE_TYPE_LABELS: Record<string, string> = {
  network_discovery: 'Network Discovery',
  network_device_posture: 'Router/Firewall Posture',
  credentialed_infrastructure: 'Credentialed Infrastructure',
  active_directory: 'Active Directory',
};

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const COL_W = 250;
const COL_GAP = 120;
const ROW_H = 46;
const NODE_W = 220;
const NODE_H = 34;
const PAD = 28;

const sourceLabel = (t?: string | null) => (t ? SOURCE_TYPE_LABELS[t] || t.replace(/_/g, ' ') : 'Unknown source');
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

export default function AttackGraphPage() {
  const [targetInput, setTargetInput] = useState('');
  const [queriedTarget, setQueriedTarget] = useState<string | null>(null);
  const [sevFilter, setSevFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [zoom, setZoom] = useState(1);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data: graph, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['attack-graph', 'cross-module', queriedTarget],
    queryFn: () => attackGraphApi.getCrossModule(queriedTarget as string),
    enabled: Boolean(queriedTarget),
  });

  const handleSearch = () => {
    const trimmed = targetInput.trim();
    if (trimmed) {
      setQueriedTarget(trimmed);
      setSelectedId(null);
    }
  };

  const nodes = useMemo(() => (Array.isArray(graph?.nodes) ? graph.nodes : []), [graph]);
  const edges = useMemo(() => (Array.isArray(graph?.edges) ? graph.edges : []), [graph]);
  const chains = useMemo(() => (Array.isArray(graph?.suggested_chains) ? graph.suggested_chains : []), [graph]);
  const sources = useMemo(() => (Array.isArray(graph?.sources) ? graph.sources : []), [graph]);

  const sevCounts = useMemo(() => {
    const c: Record<string, number> = {};
    nodes.forEach((n) => {
      const s = normSeverity(n.severity);
      c[s] = (c[s] || 0) + 1;
    });
    return c;
  }, [nodes]);

  const q = query.trim().toLowerCase();
  const visible = useMemo(
    () =>
      nodes.filter(
        (n) =>
          (sevFilter === 'all' || normSeverity(n.severity) === sevFilter) &&
          (!q || n.label.toLowerCase().includes(q) || sourceLabel(n.source_scan_type).toLowerCase().includes(q))
      ),
    [nodes, sevFilter, q]
  );

  // Column layout: one lane per contributing source module, rows ranked by severity.
  const layout = useMemo(() => {
    const lanes: string[] = [];
    nodes.forEach((n) => {
      const k = n.source_scan_type || 'unknown';
      if (!lanes.includes(k)) lanes.push(k);
    });
    const pos: Record<string, { x: number; y: number; node: AttackGraphNode }> = {};
    const laneRows: Record<string, number> = {};
    [...nodes]
      .sort((a, b) => (SEV_RANK[normSeverity(a.severity)] ?? 9) - (SEV_RANK[normSeverity(b.severity)] ?? 9))
      .forEach((n) => {
        const k = n.source_scan_type || 'unknown';
        const col = lanes.indexOf(k);
        const row = laneRows[k] || 0;
        laneRows[k] = row + 1;
        pos[n.id] = { x: PAD + col * (COL_W + COL_GAP), y: PAD + 26 + row * ROW_H, node: n };
      });
    const maxRows = Math.max(1, ...Object.values(laneRows));
    return {
      lanes,
      pos,
      width: PAD * 2 + Math.max(1, lanes.length) * COL_W + Math.max(0, lanes.length - 1) * COL_GAP,
      height: PAD * 2 + 26 + maxRows * ROW_H,
    };
  }, [nodes]);

  const visibleIds = useMemo(() => new Set(visible.map((n) => n.id)), [visible]);
  const selected = nodes.find((n) => n.id === selectedId) || null;
  const selectedEdges = selected ? edges.filter((e) => e.from === selected.id || e.to === selected.id) : [];
  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const hot = nodes.filter((n) => ['critical', 'high'].includes(normSeverity(n.severity))).length;
  const crossDomain = chains.filter((c) => c.cross_domain).length;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Cross-Module Attack Graph']}
        title="Cross-Module Attack Graph"
        icon={GitBranch}
        subtitle="Correlates Network Discovery, Router/Firewall Posture, Credentialed Infrastructure, and Active Directory results for a target into a single graph, surfacing chains where a finding from one module plausibly connects to a finding from another (e.g. a default router credential reaching a Kerberoastable domain account)."
      />
      <StepRibbon
        title="Attack graph"
        steps={[
          { label: 'Collect', hint: 'Findings from every scanner module' },
          { label: 'Link', hint: 'Entities and shared assets join up' },
          { label: 'Chain', hint: 'Suggested attack chains, ranked' },
        ]}
      />

      <Card title="Target" icon={Search} sub="Correlation is by exact target string match. Use the same target label you scanned with in Network Discovery, Router Posture, Credentialed Infrastructure or AD scans.">
        <div className="an-row">
          <label className="grow tz-search" style={{ maxWidth: 'none' }}>
            <Search aria-hidden />
            <input
              type="text"
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
              placeholder="10.0.1.0/24 (exact target label used across those scans)"
              aria-label="Target label"
              className="tz-mono"
            />
          </label>
          <button type="button" className="tz-btn" data-tone="primary" style={{ height: 36 }} onClick={handleSearch} disabled={!targetInput.trim() || isLoading}>
            <Network /> {isLoading ? 'Building...' : 'Build Graph'}
          </button>
        </div>
      </Card>

      {!queriedTarget && (
        <section className="tz-card">
          <EmptyBlock icon={GitBranch} title="No graph yet" text="Enter a target label above to correlate every completed scan for that target into one graph." />
        </section>
      )}

      {queriedTarget && isLoading && (
        <>
          <StripSkeleton cells={5} />
          <PanelSkeleton rows={8} minHeight={360} />
        </>
      )}

      {isError && (
        <section className="tz-card">
          <ErrorBlock title="Could not build attack graph" message={errMsg(error, 'Unknown error')} onRetry={() => refetch()} />
        </section>
      )}

      {graph && sources.length === 0 && (
        <section className="tz-card">
          <EmptyBlock
            icon={Network}
            title="No completed scans for this target"
            text={
              <>
                Nothing found for <span className="tz-mono">{graph.target}</span> across Network Discovery, Router Posture, Credentialed Infrastructure, or Active Directory.
              </>
            }
          />
        </section>
      )}

      {graph && sources.length > 0 && (
        <>
          <div className="tz-strip" aria-label="Attack graph summary">
            <StripCell label="Target" small>
              <span className="tz-ellipsis tz-mono" title={graph.target}>{graph.target}</span>
            </StripCell>
            <StripCell label="Findings" sub={`${hot} critical / high`}>{nodes.length}</StripCell>
            <StripCell label="Links" sub="correlated edges">{edges.length}</StripCell>
            <StripCell label="Attack chains" sub={`${crossDomain} cross-domain`}>
              <span style={chains.length ? { color: 'var(--red)' } : undefined}>{chains.length}</span>
            </StripCell>
            <StripCell label="Sources" sub={sources.map((s) => sourceLabel(s.source_scan_type)).slice(0, 2).join(', ')}>{sources.length}</StripCell>
          </div>

          <div className="an-split is-wide-aside">
            <section className="an-canvas-panel" aria-label="Attack graph canvas">
              <div className="an-toolbar">
                <SearchBox value={query} onChange={setQuery} placeholder="Find finding or source" ariaLabel="Find node" />
                <Chips
                  label="Severity"
                  value={sevFilter}
                  onChange={setSevFilter}
                  options={[
                    { id: 'all', label: 'All', count: nodes.length },
                    ...['critical', 'high', 'medium', 'low', 'info']
                      .filter((s) => sevCounts[s])
                      .map((s) => ({ id: s, label: s, count: sevCounts[s], dot: { sev: s } })),
                  ]}
                />
                <span className="grow" />
                <ZoomControls
                  onIn={() => setZoom((z) => Math.min(2, +(z + 0.15).toFixed(2)))}
                  onOut={() => setZoom((z) => Math.max(0.4, +(z - 0.15).toFixed(2)))}
                  onReset={() => setZoom(1)}
                  label={`${Math.round(zoom * 100)}%`}
                />
              </div>
              <div className="an-canvas" style={{ minHeight: 320, maxHeight: 620 }}>
                {nodes.length === 0 ? (
                  <EmptyBlock icon={GitBranch} title="No findings reported" />
                ) : (
                  <svg width={layout.width * zoom} height={layout.height * zoom} viewBox={`0 0 ${layout.width} ${layout.height}`} className="block" role="img" aria-label="Findings grouped by source module">
                    {layout.lanes.map((lane, i) => (
                      <text key={lane} x={PAD + i * (COL_W + COL_GAP)} y={PAD + 4} fontSize={11} fontWeight={600} letterSpacing="0.05em" fill="rgb(var(--c-muted))" style={{ textTransform: 'uppercase' }}>
                        {sourceLabel(lane === 'unknown' ? null : lane).toUpperCase()}
                      </text>
                    ))}
                    {edges.map((e, i) => {
                      const a = layout.pos[e.from];
                      const b = layout.pos[e.to];
                      if (!a || !b) return null;
                      const dim = !(visibleIds.has(e.from) && visibleIds.has(e.to));
                      const on = selected && (e.from === selected.id || e.to === selected.id);
                      const sameCol = a.x === b.x;
                      const x1 = sameCol ? a.x + NODE_W : a.x < b.x ? a.x + NODE_W : a.x;
                      const x2 = sameCol ? b.x + NODE_W : a.x < b.x ? b.x : b.x + NODE_W;
                      const y1 = a.y + NODE_H / 2;
                      const y2 = b.y + NODE_H / 2;
                      const bow = sameCol ? 46 : Math.abs(x2 - x1) / 2;
                      const dir = sameCol ? 1 : a.x < b.x ? 1 : -1;
                      return (
                        <path
                          key={`${e.from}-${e.to}-${i}`}
                          d={`M ${x1} ${y1} C ${x1 + dir * bow} ${y1}, ${x2 + (sameCol ? 1 : -dir) * bow} ${y2}, ${x2} ${y2}`}
                          fill="none"
                          stroke={on ? 'var(--accent)' : 'rgb(var(--c-muted))'}
                          strokeWidth={on ? 2 : 1.2}
                          opacity={dim ? 0.08 : on ? 0.95 : 0.4}
                        >
                          <title>{e.kind}</title>
                        </path>
                      );
                    })}
                    {nodes.map((n) => {
                      const p = layout.pos[n.id];
                      if (!p) return null;
                      const sev = normSeverity(n.severity);
                      const dim = !visibleIds.has(n.id);
                      const isSel = selectedId === n.id;
                      return (
                        <g
                          key={n.id}
                          data-sev={sev}
                          transform={`translate(${p.x}, ${p.y})`}
                          opacity={dim ? 0.2 : 1}
                          style={{ cursor: 'pointer', outline: 'none' }}
                          tabIndex={0}
                          role="button"
                          aria-label={`${n.label}, ${sev}`}
                          aria-pressed={isSel}
                          onClick={() => setSelectedId(isSel ? null : n.id)}
                          onKeyDown={(ev) => {
                            if (ev.key === 'Enter' || ev.key === ' ') {
                              ev.preventDefault();
                              setSelectedId(isSel ? null : n.id);
                            }
                          }}
                        >
                          <title>{`${n.label} (${sev})`}</title>
                          <rect width={NODE_W} height={NODE_H} rx={8} fill="var(--card)" stroke={isSel ? 'var(--accent)' : 'var(--hair-strong)'} strokeWidth={isSel ? 2 : 1} />
                          <rect width={4} height={NODE_H} rx={2} fill="var(--sev)" />
                          <text x={14} y={NODE_H / 2 + 4} fontSize={12} fill="rgb(var(--c-text))">{clip(n.label, 30)}</text>
                        </g>
                      );
                    })}
                  </svg>
                )}
              </div>
              <div className="an-legend">
                {['critical', 'high', 'medium', 'low', 'info'].map((s) => (
                  <span key={s} data-sev={s}>
                    <i className="dot" style={{ background: 'var(--sev)' }} /> {s}
                  </span>
                ))}
                <span className="sp" />
                <span><i style={{ background: 'rgb(var(--c-muted))' }} /> correlation</span>
                <span>{visible.length} of {nodes.length} shown</span>
              </div>
            </section>

            <aside className="an-side an-stack">
              {selected ? (
                <Card title="Finding detail" icon={ShieldAlert} aside={<button type="button" className="tz-btn" onClick={() => setSelectedId(null)}>Clear</button>}>
                  <p style={{ margin: '0 0 10px', fontSize: 14, fontWeight: 500, overflowWrap: 'anywhere' }}>{selected.label}</p>
                  <dl className="tz-kv">
                    <dt>Severity</dt>
                    <dd><SeverityChip severity={selected.severity} /></dd>
                    <dt>Source</dt>
                    <dd>{sourceLabel(selected.source_scan_type)}</dd>
                    <dt>Finding #</dt>
                    <dd className="tz-mono">{selected.finding_index}</dd>
                    <dt>Links</dt>
                    <dd>{selectedEdges.length}</dd>
                  </dl>
                  {selectedEdges.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <p className="an-section-title">Connected findings</p>
                      <div className="an-stack" style={{ gap: 6 }}>
                        {selectedEdges.map((e, i) => {
                          const otherId = e.from === selected.id ? e.to : e.from;
                          const other = nodeById.get(otherId);
                          return (
                            <button key={`${otherId}-${i}`} type="button" className="tz-btn" style={{ justifyContent: 'flex-start', height: 'auto', padding: '6px 10px', textAlign: 'left' }} onClick={() => setSelectedId(otherId)} title={other?.label || otherId}>
                              <span className="tz-ellipsis" style={{ maxWidth: 240 }}>{other?.label || otherId}</span>
                              <Tag>{e.kind}</Tag>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </Card>
              ) : (
                <Card title="Contributing scans" icon={Network} sub="Select a finding in the graph for details.">
                  <div className="an-stack" style={{ gap: 0 }}>
                    {sources.map((source) => (
                      <div key={source.source_scan_type} className="an-item" style={{ padding: '9px 0' }}>
                        <div className="an-item-head">
                          <span className="an-item-title">{sourceLabel(source.source_scan_type)}</span>
                          <b style={{ fontVariantNumeric: 'tabular-nums' }}>{source.finding_count}</b>
                        </div>
                        <p className="an-item-sub">finding(s)</p>
                      </div>
                    ))}
                  </div>
                </Card>
              )}
            </aside>
          </div>

          {chains.length > 0 && (
            <Card title="Suggested attack chains" icon={ShieldAlert} sub={`${chains.length} chain(s), ${crossDomain} spanning more than one module`} bodyClass="">
              {chains.map((chain) => (
                <div key={chain.id} className="an-item" data-sev={normSeverity(chain.severity)}>
                  <div className="an-item-head">
                    <span className="an-item-title">{chain.label}</span>
                    <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center', flex: 'none' }}>
                      {chain.cross_domain && <Tag tone="accent">cross-domain</Tag>}
                      <SeverityChip severity={chain.severity} />
                    </span>
                  </div>
                  <p className="an-item-sub">{chain.description}</p>
                  {chain.cross_domain && chain.source_types_involved && (
                    <p className="an-item-sub">Spans: {chain.source_types_involved.map((t) => SOURCE_TYPE_LABELS[t] || t).join(' + ')}</p>
                  )}
                </div>
              ))}
            </Card>
          )}

          <section className="tz-card">
            <header className="tz-card-head">
              <h2 className="tz-card-title">Findings</h2>
              <span className="tz-muted" style={{ fontSize: 12 }}>{visible.length} of {nodes.length}</span>
            </header>
            {isLoading ? (
              <TableSkeleton rows={6} cols={3} />
            ) : visible.length === 0 ? (
              <EmptyBlock icon={Search} title={nodes.length === 0 ? 'No findings reported' : 'No findings match these filters'} />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr>
                      <th>Finding</th>
                      <th>Source</th>
                      <th>Severity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((node) => (
                      <tr
                        key={node.id}
                        className="tz-row"
                        tabIndex={0}
                        aria-selected={selectedId === node.id}
                        onClick={() => setSelectedId(node.id)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') setSelectedId(node.id);
                        }}
                      >
                        <td style={{ maxWidth: 520 }}>
                          <span className="tz-cell-title tz-ellipsis" title={node.label}>{node.label}</span>
                        </td>
                        <td>{SOURCE_TYPE_LABELS[node.source_scan_type || ''] || node.source_scan_type || '—'}</td>
                        <td><SeverityChip severity={node.severity} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
