'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Boxes, GitBranch, Info, Network, ShieldQuestion } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import { digitalTwinApi, type DtAsset, type DtRelationship, type DtTwin } from '@/lib/api/digital-twin';
import {
  Card,
  Chips,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  SearchBox,
  StripCell,
  StripSkeleton,
  Tag,
  TableSkeleton,
  ZoomControls,
  errMsg,
} from '@/components/features/analysis-kit';

/** Same sessionStorage keys the Digital Twin Command Center (`/digital-twin`) already uses. */
const WS_KEY = 'ic.ws';
const TWIN_KEY = 'dt.twin_id';

/** siorf/intelligence/schema.py ASSET_TYPES - the real asset_type values this platform's
 *  asset/relationship graph can contain, grouped into this screen's view filters. Nothing invented:
 *  every type below is one of the 30 in that tuple, and every one of those 30 is placed somewhere. */
const VIEW_ASSET_TYPES: Record<string, string[]> = {
  network: ['domain', 'subdomain', 'ip_address', 'hostname', 'url', 'network_service', 'certificate'],
  identity: ['identity', 'service_account', 'group', 'role', 'policy'],
  cloud: ['cloud_resource', 'tenant'],
  container: ['container', 'container_image', 'kubernetes_resource'],
  application: [
    'web_application', 'api_service', 'api_endpoint', 'business_application', 'mobile_application',
    'database', 'server', 'virtual_machine', 'software_package', 'binary_artifact', 'repository',
    'source_file', 'secret_metadata',
  ],
};

/** Spec 33.2 also names a "business service" and a "security control" view. Neither is an
 *  ic_assets asset_type: business services live in `dt_business_services` (GET
 *  /models/{id}/business-services) and security controls live in `px_controls` - neither is a node
 *  in THIS graph (GET /models/{id}/assets + /relationships). Rather than render an empty canvas
 *  with no explanation, picking either view shows this message honestly instead of a filter result. */
const UNMODELED_VIEWS: Record<string, string> = {
  business_service:
    "Business services are a separate entity (dt_business_services, read via the Business Services panel on the Asset Inspector / Command Center) - they have no asset_type and are not a node on this topology graph.",
  security_control:
    'Security controls (px_controls) are not represented as nodes anywhere in this asset/relationship graph - there is no asset_type for them. The closest real per-asset signal is a missing_control exposure or a Crown Jewel designation\'s control_coverage, both shown on the Asset Inspector.',
};

const VIEW_OPTIONS: { id: string; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'network', label: 'Network' },
  { id: 'identity', label: 'Identity' },
  { id: 'cloud', label: 'Cloud' },
  { id: 'container', label: 'Container' },
  { id: 'application', label: 'Application' },
  { id: 'business_service', label: 'Business service' },
  { id: 'security_control', label: 'Security control' },
];

const COL_W = 230;
const COL_GAP = 110;
const ROW_H = 44;
const NODE_W = 200;
const NODE_H = 32;
const PAD = 28;

const CRIT_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const typeLabel = (t: string) => t.replace(/_/g, ' ');
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

function critTone(c?: string | null): 'red' | 'amber' | 'green' | undefined {
  const v = String(c || '').toLowerCase();
  if (v === 'critical' || v === 'high') return 'red';
  if (v === 'medium') return 'amber';
  if (v === 'low') return 'green';
  return undefined;
}

export default function DigitalTwinTopologyPage() {
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [view, setView] = useState('all');
  const [query, setQuery] = useState('');
  const [zoom, setZoom] = useState(1);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem(WS_KEY) || '');
      setTwinId(window.sessionStorage.getItem(TWIN_KEY) || '');
    } catch {
      /* storage unavailable */
    }
  }, []);

  const { data: wsList } = useQuery({ queryKey: ['dt', 'topology', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => {
    if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id);
  }, [ws, wsList]);

  const pickWs = (v: string) => {
    setWs(v);
    setTwinId('');
    setSelectedId(null);
    try {
      window.sessionStorage.setItem(WS_KEY, v);
      window.sessionStorage.removeItem(TWIN_KEY);
    } catch {
      /* ignore */
    }
  };
  const pickTwin = (id: string) => {
    setTwinId(id);
    setSelectedId(null);
    try {
      window.sessionStorage.setItem(TWIN_KEY, id);
    } catch {
      /* ignore */
    }
  };

  const models = useQuery({
    queryKey: ['dt', ws, 'topology', 'models'],
    queryFn: () => digitalTwinApi.listModels(ws, { limit: 100 }),
    enabled: Boolean(ws),
  });
  const twins: DtTwin[] = models.data?.items ?? [];
  useEffect(() => {
    if (ws && !twinId && twins.length) pickTwin(twins[0].twin_id);
  }, [ws, twinId, twins]);
  const twin = twins.find((t) => t.twin_id === twinId) || null;

  const assetsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'topology', 'assets'],
    queryFn: () => digitalTwinApi.listAssets(ws, twinId, { limit: 2000 }),
    enabled: Boolean(ws && twinId),
  });
  const relsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'topology', 'relationships'],
    queryFn: () => digitalTwinApi.listRelationships(ws, twinId, { limit: 2000 }),
    enabled: Boolean(ws && twinId),
  });

  const allAssets: DtAsset[] = assetsQ.data?.items ?? [];
  const allRels: DtRelationship[] = relsQ.data?.items ?? [];
  const assetById = useMemo(() => new Map(allAssets.map((a) => [a.asset_id, a])), [allAssets]);

  const unmodeledReason = UNMODELED_VIEWS[view];
  const viewTypes = VIEW_ASSET_TYPES[view] || null; // null = 'all' (no restriction)

  const viewAssets = useMemo(() => {
    if (unmodeledReason) return [];
    if (!viewTypes) return allAssets;
    const allow = new Set(viewTypes);
    return allAssets.filter((a) => allow.has(a.asset_type));
  }, [allAssets, viewTypes, unmodeledReason]);

  const q = query.trim().toLowerCase();
  const visible = useMemo(
    () =>
      viewAssets.filter(
        (a) =>
          !q ||
          a.display_name.toLowerCase().includes(q) ||
          String(a.canonical_key || '').toLowerCase().includes(q) ||
          a.asset_type.toLowerCase().includes(q)
      ),
    [viewAssets, q]
  );
  const visibleIds = useMemo(() => new Set(visible.map((a) => a.asset_id)), [visible]);

  // Edges drawn only between two assets both present in the CURRENT view (viewAssets, before the
  // search dims anything further) - a half-edge to a node outside the view filter has nowhere to
  // land. `hiddenByView` counts relationships this hides so that is stated plainly, not silently.
  const viewAssetIds = useMemo(() => new Set(viewAssets.map((a) => a.asset_id)), [viewAssets]);
  const shownRels = useMemo(
    () => allRels.filter((r) => viewAssetIds.has(r.source_id) && viewAssetIds.has(r.target_id)),
    [allRels, viewAssetIds]
  );
  const hiddenByView = allRels.length - shownRels.length;

  const layout = useMemo(() => {
    const lanes = Array.from(new Set(viewAssets.map((a) => a.asset_type))).sort();
    const pos: Record<string, { x: number; y: number; asset: DtAsset }> = {};
    const laneRows: Record<string, number> = {};
    [...viewAssets]
      .sort((a, b) => (CRIT_RANK[String(a.criticality || '').toLowerCase()] ?? 9) - (CRIT_RANK[String(b.criticality || '').toLowerCase()] ?? 9))
      .forEach((a) => {
        const col = lanes.indexOf(a.asset_type);
        const row = laneRows[a.asset_type] || 0;
        laneRows[a.asset_type] = row + 1;
        pos[a.asset_id] = { x: PAD + col * (COL_W + COL_GAP), y: PAD + 26 + row * ROW_H, asset: a };
      });
    const maxRows = Math.max(1, ...Object.values(laneRows));
    return {
      lanes,
      pos,
      width: PAD * 2 + Math.max(1, lanes.length) * COL_W + Math.max(0, lanes.length - 1) * COL_GAP,
      height: PAD * 2 + 26 + maxRows * ROW_H,
    };
  }, [viewAssets]);

  const selected = selectedId ? assetById.get(selectedId) || null : null;
  const selectedRels = selected ? shownRels.filter((r) => r.source_id === selected.asset_id || r.target_id === selected.asset_id) : [];

  const loading = Boolean(ws && twinId) && (assetsQ.isLoading || relsQ.isLoading);
  const isError = assetsQ.isError || relsQ.isError;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Digital Twin', 'Topology Explorer']}
        title="Enterprise Topology Explorer"
        icon={Network}
        subtitle="Interactive topology over this twin's in-scope assets and relationships (GET /models/{id}/assets + /relationships). View filters group the real asset_type values present in this graph - a view with no backing data says so plainly instead of rendering an empty canvas."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">
            Workspace
            <select
              aria-label="Workspace"
              value={ws}
              onChange={(e) => pickWs(e.target.value)}
              className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
            >
              {(wsList?.workspaces ?? []).map((w) => (
                <option key={w.workspace_id} value={w.workspace_id}>
                  {w.name}
                </option>
              ))}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Topology"
        steps={[
          { label: 'Pick twin', hint: 'A named, typed scope over the asset graph' },
          { label: 'Filter view', hint: 'Network / identity / cloud / container / application' },
          { label: 'Inspect', hint: 'Click a node for a summary; open the full inspector for detail' },
        ]}
      />

      {!ws && (
        <section className="tz-card">
          <EmptyBlock icon={Network} title="No workspace selected" text="Pick a workspace above, or create one under Workspaces first." />
        </section>
      )}

      {ws && models.isLoading && <PanelSkeleton rows={3} />}
      {ws && models.isError && (
        <section className="tz-card">
          <ErrorBlock title="Could not load digital twins" message={errMsg(models.error, 'Unknown error')} onRetry={() => models.refetch()} />
        </section>
      )}

      {ws && !models.isLoading && !models.isError && twins.length === 0 && (
        <section className="tz-card">
          <EmptyBlock icon={Boxes} title="No digital twins yet" text="Create one from the Digital Twin Command Center first.">
            <Link href="/digital-twin" className="tz-btn">
              Open Command Center
            </Link>
          </EmptyBlock>
        </section>
      )}

      {ws && twins.length > 0 && (
        <Card title="Digital twin" icon={Boxes} sub={`${twins.length} twin(s) in this workspace`}>
          <div className="flex flex-wrap gap-2">
            {twins.map((t) => (
              <button
                key={t.twin_id}
                type="button"
                className="tz-chip"
                aria-pressed={twinId === t.twin_id}
                onClick={() => pickTwin(t.twin_id)}
                title={t.description || t.name}
              >
                {t.name} <Tag tone="blue">{t.twin_type}</Tag>
              </button>
            ))}
          </div>
        </Card>
      )}

      {ws && twin && (
        <>
          {loading && (
            <>
              <StripSkeleton cells={4} />
              <PanelSkeleton rows={8} minHeight={360} />
            </>
          )}

          {isError && (
            <section className="tz-card">
              <ErrorBlock
                title="Could not load this twin's topology"
                message={errMsg(assetsQ.error || relsQ.error, 'Unknown error')}
                onRetry={() => {
                  assetsQ.refetch();
                  relsQ.refetch();
                }}
              />
            </section>
          )}

          {!loading && !isError && (
            <>
              <div className="tz-strip" aria-label="Topology summary">
                <StripCell label="Twin" small>
                  <span className="tz-ellipsis">{twin.name}</span>
                </StripCell>
                <StripCell label="Assets in scope">{assetsQ.data?.total ?? allAssets.length}</StripCell>
                <StripCell label="Relationships in scope">{relsQ.data?.total ?? allRels.length}</StripCell>
                <StripCell label="Shown in this view" sub={hiddenByView > 0 ? `${hiddenByView} relationship(s) hidden (endpoint outside this view)` : undefined}>
                  {viewAssets.length} asset(s) / {shownRels.length} link(s)
                </StripCell>
              </div>

              <Card title="View" icon={ShieldQuestion} sub="Groups the real asset_type values present in this twin's graph. Nothing here is fabricated for a view with no data.">
                <Chips
                  label="Topology view"
                  value={view}
                  onChange={(v) => {
                    setView(v);
                    setSelectedId(null);
                  }}
                  options={VIEW_OPTIONS.map((o) => ({
                    id: o.id,
                    label: o.label,
                    count: o.id === 'all' ? allAssets.length : o.id in UNMODELED_VIEWS ? undefined : allAssets.filter((a) => (VIEW_ASSET_TYPES[o.id] || []).includes(a.asset_type)).length,
                  }))}
                />
              </Card>

              {unmodeledReason ? (
                <section className="tz-card">
                  <EmptyBlock icon={Info} title="Not modeled as a topology view" text={unmodeledReason} />
                </section>
              ) : allAssets.length === 0 ? (
                <section className="tz-card">
                  <EmptyBlock icon={Network} title="No assets in scope" text="This twin's asset_scope matches nothing in the current asset graph yet. Sync or widen its scope from the Command Center." />
                </section>
              ) : viewAssets.length === 0 ? (
                <section className="tz-card">
                  <EmptyBlock icon={Network} title={`No ${typeLabel(view)} assets modeled`} text={`None of this twin's in-scope assets have an asset_type that belongs to the ${typeLabel(view)} view. That means no such asset exists in scope, not a loading error.`} />
                </section>
              ) : (
                <div className="an-split is-wide-aside">
                  <section className="an-canvas-panel" aria-label="Topology canvas">
                    <div className="an-toolbar">
                      <SearchBox value={query} onChange={setQuery} placeholder="Find asset by name, key or type" ariaLabel="Find asset" />
                      <span className="grow" />
                      <ZoomControls
                        onIn={() => setZoom((z) => Math.min(2, +(z + 0.15).toFixed(2)))}
                        onOut={() => setZoom((z) => Math.max(0.4, +(z - 0.15).toFixed(2)))}
                        onReset={() => setZoom(1)}
                        label={`${Math.round(zoom * 100)}%`}
                      />
                    </div>
                    <div className="an-canvas" style={{ minHeight: 320, maxHeight: 620 }}>
                      <svg width={layout.width * zoom} height={layout.height * zoom} viewBox={`0 0 ${layout.width} ${layout.height}`} className="block" role="img" aria-label="Assets grouped by type">
                        {layout.lanes.map((lane, i) => (
                          <text key={lane} x={PAD + i * (COL_W + COL_GAP)} y={PAD + 4} fontSize={11} fontWeight={600} letterSpacing="0.05em" fill="rgb(var(--c-muted))" style={{ textTransform: 'uppercase' }}>
                            {typeLabel(lane).toUpperCase()}
                          </text>
                        ))}
                        {shownRels.map((r, i) => {
                          const a = layout.pos[r.source_id];
                          const b = layout.pos[r.target_id];
                          if (!a || !b) return null;
                          const dim = !(visibleIds.has(r.source_id) && visibleIds.has(r.target_id));
                          const on = selected && (r.source_id === selected.asset_id || r.target_id === selected.asset_id);
                          const sameCol = a.x === b.x;
                          const x1 = sameCol ? a.x + NODE_W : a.x < b.x ? a.x + NODE_W : a.x;
                          const x2 = sameCol ? b.x + NODE_W : a.x < b.x ? b.x : b.x + NODE_W;
                          const y1 = a.y + NODE_H / 2;
                          const y2 = b.y + NODE_H / 2;
                          const bow = sameCol ? 40 : Math.abs(x2 - x1) / 2;
                          const dir = sameCol ? 1 : a.x < b.x ? 1 : -1;
                          return (
                            <path
                              key={`${r.source_id}-${r.target_id}-${i}`}
                              d={`M ${x1} ${y1} C ${x1 + dir * bow} ${y1}, ${x2 + (sameCol ? 1 : -dir) * bow} ${y2}, ${x2} ${y2}`}
                              fill="none"
                              stroke={on ? 'var(--accent)' : 'rgb(var(--c-muted))'}
                              strokeWidth={on ? 2 : 1.2}
                              opacity={dim ? 0.08 : on ? 0.95 : 0.4}
                            >
                              <title>{r.rel_type}</title>
                            </path>
                          );
                        })}
                        {viewAssets.map((a) => {
                          const p = layout.pos[a.asset_id];
                          if (!p) return null;
                          const dim = !visibleIds.has(a.asset_id);
                          const isSel = selectedId === a.asset_id;
                          const tone = critTone(a.criticality);
                          return (
                            <g
                              key={a.asset_id}
                              transform={`translate(${p.x}, ${p.y})`}
                              opacity={dim ? 0.2 : 1}
                              style={{ cursor: 'pointer', outline: 'none' }}
                              tabIndex={0}
                              role="button"
                              aria-label={`${a.display_name}, ${a.asset_type}`}
                              aria-pressed={isSel}
                              onClick={() => setSelectedId(isSel ? null : a.asset_id)}
                              onKeyDown={(ev) => {
                                if (ev.key === 'Enter' || ev.key === ' ') {
                                  ev.preventDefault();
                                  setSelectedId(isSel ? null : a.asset_id);
                                }
                              }}
                            >
                              <title>{`${a.display_name} (${a.asset_type}${a.criticality ? ', ' + a.criticality : ''})`}</title>
                              <rect width={NODE_W} height={NODE_H} rx={8} fill="var(--card)" stroke={isSel ? 'var(--accent)' : 'var(--hair-strong)'} strokeWidth={isSel ? 2 : 1} />
                              <rect width={4} height={NODE_H} rx={2} fill={tone === 'red' ? 'var(--red)' : tone === 'amber' ? 'var(--amber)' : tone === 'green' ? 'var(--green)' : 'rgb(var(--c-muted))'} />
                              <text x={12} y={NODE_H / 2 + 4} fontSize={12} fill="rgb(var(--c-text))">
                                {clip(a.display_name, 26)}
                              </text>
                            </g>
                          );
                        })}
                      </svg>
                    </div>
                    <div className="an-legend">
                      {(['critical', 'high', 'medium', 'low'] as const).map((c) => (
                        <span key={c}>
                          <i className="dot" style={{ background: critTone(c) === 'red' ? 'var(--red)' : critTone(c) === 'amber' ? 'var(--amber)' : 'var(--green)' }} /> {c}
                        </span>
                      ))}
                      <span>
                        <i style={{ background: 'rgb(var(--c-muted))' }} /> unrated
                      </span>
                      <span className="sp" />
                      <span>{visible.length} of {viewAssets.length} shown</span>
                    </div>
                  </section>

                  <aside className="an-side an-stack">
                    {selected ? (
                      <Card title="Asset summary" icon={Network} aside={<button type="button" className="tz-btn" onClick={() => setSelectedId(null)}>Clear</button>}>
                        <p style={{ margin: '0 0 10px', fontSize: 14, fontWeight: 500, overflowWrap: 'anywhere' }}>{selected.display_name}</p>
                        <dl className="tz-kv">
                          <dt>Type</dt>
                          <dd><Tag>{typeLabel(selected.asset_type)}</Tag></dd>
                          <dt>Criticality</dt>
                          <dd>{selected.criticality ? <Tag tone={critTone(selected.criticality)}>{selected.criticality}</Tag> : <span className="tz-muted">unrated</span>}</dd>
                          <dt>Lifecycle</dt>
                          <dd>{selected.lifecycle_status || <span className="tz-muted">-</span>}</dd>
                          <dt>Canonical key</dt>
                          <dd className="tz-mono tz-ellipsis" style={{ maxWidth: 220 }} title={String(selected.canonical_key || '')}>
                            {String(selected.canonical_key || '-')}
                          </dd>
                          <dt>Relationships</dt>
                          <dd>{selectedRels.length}</dd>
                        </dl>
                        {selectedRels.length > 0 && (
                          <div style={{ marginTop: 12 }}>
                            <p className="an-section-title">Connected assets</p>
                            <div className="an-stack" style={{ gap: 6 }}>
                              {selectedRels.slice(0, 25).map((r, i) => {
                                const otherId = r.source_id === selected.asset_id ? r.target_id : r.source_id;
                                const other = assetById.get(otherId);
                                return (
                                  <button
                                    key={`${otherId}-${i}`}
                                    type="button"
                                    className="tz-btn"
                                    style={{ justifyContent: 'flex-start', height: 'auto', padding: '6px 10px', textAlign: 'left' }}
                                    onClick={() => setSelectedId(otherId)}
                                    title={other?.display_name || otherId}
                                  >
                                    <span className="tz-ellipsis" style={{ maxWidth: 200 }}>{other?.display_name || otherId}</span>
                                    <Tag>{r.rel_type}</Tag>
                                  </button>
                                );
                              })}
                            </div>
                          </div>
                        )}
                        <div style={{ marginTop: 14 }}>
                          <Link href={`/digital-twin/assets/${encodeURIComponent(selected.asset_id)}`} className="tz-btn is-primary">
                            Open full inspector
                          </Link>
                        </div>
                      </Card>
                    ) : (
                      <Card title="Asset types in this view" icon={GitBranch} sub="Select a node in the graph for a summary.">
                        <div className="an-stack" style={{ gap: 0 }}>
                          {layout.lanes.map((lane) => {
                            const count = viewAssets.filter((a) => a.asset_type === lane).length;
                            return (
                              <div key={lane} className="an-item" style={{ padding: '9px 0' }}>
                                <div className="an-item-head">
                                  <span className="an-item-title">{typeLabel(lane)}</span>
                                  <b style={{ fontVariantNumeric: 'tabular-nums' }}>{count}</b>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </Card>
                    )}
                  </aside>
                </div>
              )}

              <section className="tz-card">
                <header className="tz-card-head">
                  <h2 className="tz-card-title">Assets</h2>
                  <span className="tz-muted" style={{ fontSize: 12 }}>{visible.length} of {viewAssets.length}</span>
                </header>
                {loading ? (
                  <TableSkeleton rows={6} cols={4} />
                ) : visible.length === 0 ? (
                  <EmptyBlock icon={Network} title={viewAssets.length === 0 ? 'No assets in this view' : 'No assets match this search'} />
                ) : (
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Asset</th>
                          <th>Type</th>
                          <th>Criticality</th>
                          <th>Lifecycle</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visible.map((a) => (
                          <tr
                            key={a.asset_id}
                            className="tz-row"
                            tabIndex={0}
                            aria-selected={selectedId === a.asset_id}
                            onClick={() => setSelectedId(a.asset_id)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') setSelectedId(a.asset_id);
                            }}
                          >
                            <td style={{ maxWidth: 420 }}>
                              <span className="tz-cell-title tz-ellipsis" title={a.display_name}>{a.display_name}</span>
                            </td>
                            <td>{typeLabel(a.asset_type)}</td>
                            <td>{a.criticality ? <Tag tone={critTone(a.criticality)}>{a.criticality}</Tag> : <span className="tz-muted">unrated</span>}</td>
                            <td>{a.lifecycle_status || <span className="tz-muted">-</span>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}
        </>
      )}

      {ws && twinId && !twin && !models.isLoading && (
        <section className="tz-card">
          <EmptyBlock icon={Boxes} title="Selected twin not found" text="It may have been archived or removed. Pick another twin above." />
        </section>
      )}
    </div>
  );
}
